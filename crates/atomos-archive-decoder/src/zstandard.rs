// SPDX-License-Identifier: Apache-2.0

//! Zstandard's frames (RFC 8878, 3.1) as a [`Decoder`](crate::Decoder) reads
//! them: each frame's header read whole by libzstd's own reader of it before
//! libzstd decodes a byte of the frame, and the frame held to what its header
//! names -- its window to the decoder's memory where the frame begins, its
//! content size to what it decodes to as it is decoded and where it ends --
//! here, at the one place a frame begins and the one place it ends. So a
//! frame has one answer, whatever the pieces it is read in.
//!
//! libzstd holds a frame to both itself on some of its ways through it only.
//! A frame that names its content size and fits whole in the room it is read
//! into is decoded there at once, held to its size and taking no window;
//! read into smaller rooms it is decoded block by block, held to its window,
//! and -- in Debian's libzstd 1.5.7; 1.6.0 mends it -- not held to its size
//! where an empty last block ends it: a frame that named 4,096 bytes and
//! held none was refused read whole and taken as whole read a byte at a
//! time, and one that named more than 64 KiB was taken read either way.
//!
//! RFC 8878's frames alone are read, data and skippable ones, one at least
//! (3): Debian builds libzstd to decode the frames of Zstandard 0.5 to 0.7
//! as well, from before the format was fixed, and holds none of those to a
//! window; libzstd's reader of a header reads none of them, and they are
//! refused here before its decoder is handed one -- said as a stream in a
//! format older than its standard ([`Error::Predating`]), not as a damaged
//! one (M4.291; the roadmap's table of what was dropped or changed).

use std::io::{self, Read};

use zstd::stream::raw::{Decoder as Context, InBuffer, Operation as _, OutBuffer};
use zstd::zstd_safe::zstd_sys::ZSTD_ErrorCode::{
    ZSTD_error_frameParameter_windowTooLarge, ZSTD_error_prefix_unknown,
};
use zstd::zstd_safe::{
    CONTENTSIZE_UNKNOWN, DCtx, DParameter, ErrorCode, FrameHeader, FrameHeaderStatus, FrameType,
    get_error_name, get_frame_header, is_error_kind,
};

use crate::library::{Begin, Library, Tapped, Want};
use crate::{Bounds, Encoding, Error, Zstd, refusal};

/// The magic numbers of Zstandard's frames from before RFC 8878, versions
/// 0.1 to 0.7, as libzstd's `zstd_legacy.h` names them: 0.1's, then 0.2's
/// to 0.7's, one after the other.
const PREDATING: [u32; 7] = [
    0xFD2F_B51E,
    0xFD2F_B522,
    0xFD2F_B523,
    0xFD2F_B524,
    0xFD2F_B525,
    0xFD2F_B526,
    0xFD2F_B527,
];

/// The largest window libzstd decodes on a 64-bit machine: 2^31 bytes.
const LARGEST_WINDOW_LOG: u32 = 31;

atomos_error::error! {
    /// How a frame is refused for its framing, by this crate's reading of it
    /// rather than libzstd's: the cause a refusal carries.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Misframed {
        /// No byte at all: a stream holds one frame at least.
        #[error("the stream holds no frame")]
        Empty,
        /// The input ends inside a frame, its header or after.
        #[error("the stream ends inside a frame")]
        Cut,
        /// libzstd's reader of a frame's header refuses it: a number that
        /// begins no frame of Zstandard, a reserved bit set, a window past the
        /// largest libzstd decodes.
        #[error("a frame's header does not read: {}", get_error_name(*code))]
        Header {
            /// libzstd's code for why.
            code: ErrorCode,
        },
        /// A frame names a window past the largest its decoder may hold.
        #[error("a frame names a window of {window} bytes, past the {most} its decoder may hold")]
        Window {
            /// The window it names.
            window: u64,
            /// The largest the decoder may hold.
            most: u64,
        },
        /// A frame holds a compressed block of no bytes.
        #[error("a frame holds a compressed block of no bytes")]
        EmptyBlock,
        /// A frame ends before it has decoded to the content size it names.
        #[error("a frame ends after {decoded} of the {named} bytes its header names")]
        Short {
            /// The content size it names.
            named: u64,
            /// What it decoded to.
            decoded: u64,
        },
        /// A frame decodes past the content size it names.
        #[error("a frame decodes past the {named} bytes its header names")]
        Long {
            /// The content size it names.
            named: u64,
        },
    }
}

/// A refusal of the framing as a read says it.
impl From<Misframed> for io::Error {
    fn from(misframed: Misframed) -> Self {
        Self::new(io::ErrorKind::InvalidData, misframed)
    }
}

/// The largest window log within `memory`: the largest power of two at
/// most it, no larger than libzstd decodes.
fn window_log(memory: u64) -> u32 {
    (u64::BITS - 1 - memory.leading_zeros()).min(LARGEST_WINDOW_LOG)
}

/// How much of a frame is known: libzstd is handed no byte of a frame past
/// it, so that it never meets a frame whole -- which it decodes at once, by
/// another way than block by block, with other refusals -- nor a block's
/// header this reading has not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    /// Up to the header of a block, not yet read.
    Block {
        /// Where the header begins, in the frame.
        at: u64,
        /// Whether the frame ends with a content checksum.
        checksum: bool,
    },
    /// The whole frame, this long.
    Whole(u64),
}

/// A frame being decoded: what it names, what it has decoded to, and how
/// much of it libzstd has taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Account {
    /// The content size it names, where it names one.
    named: Option<u64>,
    /// What it has decoded to.
    decoded: u64,
    /// How many of its bytes libzstd has taken.
    taken: u64,
    /// How much of it is known.
    known: Known,
}

/// What is known of a frame once `header`, the header of its block at
/// `at`, is read (RFC 8878, 3.1.1.2.1): the frame up to the next block's
/// header, or the whole frame where the block is its last -- refused where
/// the block is a compressed one of no bytes, which holds no literals
/// section and so is none (3.1.1.3), and which libzstd 1.5.7 takes as empty
/// block by block and refuses at once.
fn block(at: u64, checksum: bool, header: [u8; 3]) -> Result<Known, Misframed> {
    let [low, middle, high] = header;
    let header = u32::from_le_bytes([low, middle, high, 0]);
    let size = u64::from(header >> 3);
    // Raw, RLE, compressed, reserved (3.1.1.2.2): an RLE block holds one
    // byte, the others as many as their size says.
    let held = match (header >> 1) & 0x03 {
        1 => 1,
        2 if size == 0 => return Err(Misframed::EmptyBlock),
        _ => size,
    };
    let after = at + 3 + held;
    Ok(if header & 1 == 0 {
        Known::Block {
            at: after,
            checksum,
        }
    } else {
        Known::Whole(after + if checksum { 4 } else { 0 })
    })
}

/// Where the stream is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Before its first frame.
    First,
    /// Inside a frame.
    Within(Account),
    /// After a frame's end.
    Between,
}

/// libzstd's decoder of a stream over its [`Tapped`] input, frame by frame.
struct Frames<R> {
    /// The input.
    input: Tapped<R>,
    /// libzstd's decoder.
    context: Context<'static>,
    /// What was read of the input: `held[start..end]` not yet decoded.
    held: Box<[u8]>,
    /// Where what is not yet decoded begins.
    start: usize,
    /// Where it ends.
    end: usize,
    /// Whether the input has ended.
    drained: bool,
    /// The largest window a frame may name.
    most: u64,
    /// Where the stream is.
    place: Place,
}

/// Zstandard, by libzstd: every frame of the file, skippable ones skipped,
/// one at least, whatever level it was written at; each held to the window
/// and the content size its header names, whatever the pieces it is read
/// in, and a frame of Zstandard's versions before RFC 8878 refused.
impl Begin for Zstd {
    fn encoding(&self) -> Encoding {
        Encoding::Zstd
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "libzstd's streaming decoder, the decoder's alone \
                  (C-TECHNOLOGIES-1): the owner table grants this file"
    )]
    fn begin<'a, R: Read + 'a>(
        self,
        input: Tapped<R>,
        bounds: Bounds,
    ) -> Result<Box<dyn Library + 'a>, Error> {
        begin(input, bounds, Context::new())
    }
}

/// libzstd's decoder over `input`, held to the largest window within
/// `bounds`' memory -- or why it could not begin: no memory for it, or a
/// bound below the least window libzstd takes, which
/// [`Decoder::new`](crate::Decoder::new) refuses before it asks.
pub(crate) fn begin<'a, R: Read + 'a>(
    input: Tapped<R>,
    bounds: Bounds,
    context: Result<Context<'static>, io::Error>,
) -> Result<Box<dyn Library + 'a>, Error> {
    let mut context = context.map_err(|error| refusal(Encoding::Zstd, bounds, None, error))?;
    let log = window_log(bounds.memory_bytes);
    context
        .set_parameter(DParameter::WindowLogMax(log))
        .map_err(|_| Error::Memory {
            encoding: Encoding::Zstd,
            limit: bounds.memory_bytes,
        })?;
    Ok(Box::new(Frames {
        input,
        context,
        // libzstd's own measure of what it decodes from at once, a block
        // and its header: a frame's longest header, 18 bytes, fits.
        held: vec![0_u8; DCtx::in_size()].into_boxed_slice(),
        start: 0,
        end: 0,
        drained: false,
        most: 1 << log,
        place: Place::First,
    }))
}

impl<R: Read> Frames<R> {
    /// More of the input after what is held: called only with room for it,
    /// which a frame's header, at most 18 bytes, always leaves.
    fn fill(&mut self) -> Result<(), io::Error> {
        self.held.copy_within(self.start..self.end, 0);
        self.end -= self.start;
        self.start = 0;
        let read = self.input.read(&mut self.held[self.end..])?;
        self.end += read;
        self.drained = read == 0;
        Ok(())
    }

    /// The next frame begun, its header whole in what is held, read by
    /// libzstd's own reader of it, and held to the decoder's memory: its
    /// account; nothing where the stream ended after a frame.
    fn next_frame(&mut self) -> Result<Option<Account>, io::Error> {
        loop {
            let waiting = &self.held[self.start..self.end];
            if waiting.is_empty() && self.drained {
                return match self.place {
                    Place::First => Err(Misframed::Empty.into()),
                    _ => Ok(None),
                };
            }
            match get_frame_header(waiting) {
                Ok(FrameHeaderStatus::Complete(header)) => return self.framed(header).map(Some),
                Ok(FrameHeaderStatus::Incomplete { .. }) if self.drained => {
                    return Err(Misframed::Cut.into());
                }
                Ok(FrameHeaderStatus::Incomplete { .. }) => self.fill()?,
                // libzstd reads no frame from before RFC 8878: one is said
                // as such, its magic number whole first.
                Err(code) => match waiting
                    .first_chunk::<4>()
                    .map(|magic| u32::from_le_bytes(*magic))
                {
                    Some(magic) if PREDATING.contains(&magic) => {
                        return Err(Error::Predating {
                            encoding: Encoding::Zstd,
                        }
                        .into());
                    }
                    None if !self.drained && is_error_kind(code, ZSTD_error_prefix_unknown) => {
                        self.fill()?;
                    }
                    _ => return Err(Misframed::Header { code }.into()),
                },
            }
        }
    }

    /// The account of the frame `header` begins: the window it names held
    /// to the largest the decoder may hold -- the very test libzstd makes
    /// where it reads a frame block by block --, and the content size it
    /// names, which a skippable frame's header names of what it skips.
    fn framed(&self, header: FrameHeader) -> Result<Account, io::Error> {
        if header.frameType == FrameType::ZSTD_skippableFrame {
            return Ok(Account {
                named: None,
                decoded: 0,
                taken: 0,
                known: Known::Whole(u64::from(header.headerSize) + header.frameContentSize),
            });
        }
        if header.windowSize > self.most {
            return Err(Misframed::Window {
                window: header.windowSize,
                most: self.most,
            }
            .into());
        }
        Ok(Account {
            named: (header.frameContentSize != CONTENTSIZE_UNKNOWN)
                .then_some(header.frameContentSize),
            decoded: 0,
            taken: 0,
            known: Known::Block {
                at: u64::from(header.headerSize),
                checksum: header.checksumFlag != 0,
            },
        })
    }
}

impl<R: Read> Read for Frames<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        // What libzstd holds of a block it has decoded is handed on first,
        // before more of the frame is read or judged: into a small room,
        // libzstd flushes a block over several reads, and takes the next
        // block handed it in the read that flushes the last byte -- the
        // header after that one, judged then, would refuse the frame for
        // its framing before the bytes before it were handed on, where a
        // larger room hands them on first (REQ-SEC-257).
        let mut flushing = matches!(self.place, Place::Within(_));
        loop {
            let mut account = match self.place {
                Place::Within(account) => account,
                Place::First | Place::Between => match self.next_frame()? {
                    Some(account) => account,
                    None => return Ok(0),
                },
            };
            self.place = Place::Within(account);
            let flush = flushing;
            flushing = false;
            let handed = if flush {
                0
            } else {
                // The header of the frame's next block, read before libzstd
                // is handed it.
                if let Known::Block { at, checksum } = account.known
                    && account.taken == at
                {
                    let Some(header) = self.held[self.start..self.end].first_chunk::<3>() else {
                        if self.drained {
                            return Err(Misframed::Cut.into());
                        }
                        self.fill()?;
                        continue;
                    };
                    account.known = block(at, checksum, *header)?;
                }
                if self.start == self.end && !self.drained {
                    self.fill()?;
                }
                let known = match account.known {
                    Known::Block { at, .. } => at,
                    Known::Whole(length) => length,
                };
                usize::try_from(known - account.taken)
                    .unwrap_or(usize::MAX)
                    .min(self.end - self.start)
            };
            let mut input = InBuffer::around(&self.held[self.start..self.start + handed]);
            let mut output = OutBuffer::around(&mut *out);
            let hint = self.context.run(&mut input, &mut output)?;
            let (taken, given) = (input.pos(), output.pos());
            self.start += taken;
            account.taken += taken as u64;
            account.decoded += given as u64;
            self.place = Place::Within(account);
            // The one place a frame is held to the content size it names:
            // past it as soon as it decodes past it, and where it ends --
            // libzstd says a frame's end by a hint of none.
            match account.named {
                Some(named) if account.decoded > named => {
                    return Err(Misframed::Long { named }.into());
                }
                Some(named) if hint == 0 && account.decoded < named => {
                    return Err(Misframed::Short {
                        named,
                        decoded: account.decoded,
                    }
                    .into());
                }
                _ => {}
            }
            if hint == 0 {
                self.place = Place::Between;
            }
            if given > 0 {
                return Ok(given);
            }
            if !flush && hint != 0 && taken == 0 && self.start == self.end && self.drained {
                return Err(Misframed::Cut.into());
            }
        }
    }
}

impl<R: Read> Library for Frames<R> {
    fn input_failed(&self) -> bool {
        self.input.failed()
    }

    /// A window past the largest the decoder may hold, as the frame's
    /// header names it: past its bound, or past the largest libzstd decodes,
    /// which no bound reaches.
    fn want(&self, error: &io::Error) -> Option<Want> {
        let bounded = match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Misframed>())
        {
            Some(Misframed::Window { .. }) => true,
            Some(Misframed::Header { code }) => {
                is_error_kind(*code, ZSTD_error_frameParameter_windowTooLarge)
            }
            _ => false,
        };
        bounded.then_some(Want::Bounded)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::mem::discriminant;

    use atomos_archive_encoder::zstd_frame;
    use zstd::zstd_safe::is_error_kind;
    use zstd::zstd_safe::zstd_sys::ZSTD_ErrorCode::ZSTD_error_prefix_unknown;

    use super::{Misframed, PREDATING, begin, window_log};
    use crate::library::Tapped;
    use crate::tests::built::{Trickling, bounded, pieces, text};
    use crate::{Bounds, Decoder, Encoding, Error, PRESET_MEMORY, Zstd, decode};

    /// A frame of one segment that names 4,096 bytes and holds one empty
    /// last block: the fuzz find of 2026-12-29 (pieceformat), as its input
    /// held it after its three bytes of bounds.
    const NAMES_4096_HOLDS_NONE: &[u8] =
        &[0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x00, 0x0f, 0x01, 0x00, 0x00];

    /// The same, flagging a content checksum and ending with the one of no
    /// bytes, the low 32 bits of XXH64's of nothing.
    const NAMES_4096_HOLDS_NONE_CHECKED: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, 0x64, 0x00, 0x0f, 0x01, 0x00, 0x00, 0x99, 0xe9, 0xd8, 0x51,
    ];

    /// A frame of one segment that names 70,000 bytes, more than
    /// [`decode`]'s piece, and holds one empty last block.
    const NAMES_70000_HOLDS_NONE: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0x70, 0x11, 0x01, 0x00, 0x01, 0x00, 0x00,
    ];

    /// A frame of Zstandard 0.7, from before RFC 8878: a window of 128 MiB,
    /// a raw block of `hello` and the block that ends it.
    const ZSTANDARD_0_7: &[u8] = &[
        0x27, 0xb5, 0x2f, 0xfd, 0x00, 0x88, 0x40, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0xc0,
        0x00, 0x00,
    ];

    /// A frame with a window of 1 KiB that names 3,500 bytes and holds
    /// 4,096: four raw blocks of 1,024 bytes, then an empty last one. Block
    /// by block, libzstd decodes into a ring of the window, two blocks and
    /// a margin, 3,136 bytes, where the content size names more.
    fn names_3500_holds_4096() -> Vec<u8> {
        // A content size of two bytes, counted from 256, and a window.
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x40, 0x00, 0xac, 0x0c];
        for byte in *b"abcd" {
            // A raw block of 1,024 bytes, not the last: its size times eight.
            frame.extend([0x00, 0x20, 0x00]);
            frame.extend([byte; 1024]);
        }
        frame.extend([0x01, 0x00, 0x00]);
        frame
    }

    /// A frame of one segment naming 16 bytes whose first block is a
    /// compressed one of no bytes, then a raw last block of 16: libzstd
    /// 1.5.7 refused it at once and took it as whole block by block.
    fn empty_compressed_block() -> Vec<u8> {
        let mut frame = vec![
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x10, 0x04, 0x00, 0x00, 0x81, 0x00, 0x00,
        ];
        frame.extend([b'x'; 16]);
        frame
    }

    /// Every way the tests read `stream` within `bounds`: whole, as
    /// [`decode`] does, in pieces of a byte and more, and into a room of
    /// 4 MiB at once -- each reading named by its piece, 0 the whole.
    fn readings(stream: &[u8], bounds: Bounds) -> Vec<(usize, Result<Vec<u8>, Error>)> {
        let mut readings = vec![(0, decode(Zstd::default(), stream, bounds))];
        for piece in [1, 2, 7, 61, 4096, 65_536, 4 << 20] {
            let (out, ended) = pieces(Encoding::Zstd, stream, bounds, piece);
            let ended = ended
                .map(|()| out)
                .map_err(|error| Error::of(&error).cloned().expect("a refusal"));
            readings.push((piece, ended));
        }
        readings
    }

    /// What the frames' reading said of a stream it refused.
    fn misframed(refused: &Error) -> Option<Misframed> {
        let Error::Damaged { why, .. } = refused else {
            return None;
        };
        why.get_ref()?.downcast_ref::<Misframed>().copied()
    }

    /// Verifies: REQ-SEC-257, REQ-SEC-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_frame_is_held_to_the_content_size_it_names_however_it_is_read() {
        let long = names_3500_holds_4096();
        let empty = empty_compressed_block();
        let frames = [
            (&empty[..], 16, Misframed::EmptyBlock),
            (
                NAMES_4096_HOLDS_NONE,
                4096,
                Misframed::Short {
                    named: 4096,
                    decoded: 0,
                },
            ),
            (
                NAMES_4096_HOLDS_NONE_CHECKED,
                4096,
                Misframed::Short {
                    named: 4096,
                    decoded: 0,
                },
            ),
            (
                NAMES_70000_HOLDS_NONE,
                70_000,
                Misframed::Short {
                    named: 70_000,
                    decoded: 0,
                },
            ),
            (&long[..], 3500, Misframed::Long { named: 3500 }),
        ];
        for (frame, named, said) in frames {
            for limit in [named, u64::MAX] {
                for (piece, ended) in readings(frame, bounded(limit)) {
                    let refused = ended.expect_err("refused");
                    assert!(
                        matches!(
                            refused,
                            Error::Damaged {
                                encoding: Encoding::Zstd,
                                ..
                            }
                        ),
                        "{piece}: {refused:?}"
                    );
                    // libzstd never meets a frame whole: in every room, the
                    // frames' reading says why.
                    assert_eq!(misframed(&refused), Some(said), "{piece}: {refused:?}");
                }
            }
        }
        // A frame that holds what it names is whole, however it is read.
        let bytes = text(70_000);
        let frame = zstd_frame(Zstd(3), &bytes).expect("a frame");
        for (piece, ended) in readings(&frame, bounded(70_000)) {
            assert_eq!(ended.ok().as_ref(), Some(&bytes), "{piece}");
        }
    }

    /// The one answer every reading of `stream` within `bounds` gives --
    /// whole, and in pieces of a byte and more: the same bytes, or a refusal
    /// of the same kind for the same cause.
    fn one_answer(stream: &[u8], bounds: Bounds) -> Result<Vec<u8>, Error> {
        let mut readings = readings(stream, bounds).into_iter();
        let (_, whole) = readings.next().expect("read whole");
        for (piece, ended) in readings {
            match (&whole, &ended) {
                (Ok(out), Ok(handed)) => assert_eq!(handed, out, "{piece}"),
                (Err(said), Err(refused)) => {
                    assert_eq!(
                        discriminant(said),
                        discriminant(refused),
                        "{piece}: {said:?} whole, {refused:?} in pieces"
                    );
                    assert_eq!(misframed(said), misframed(refused), "{piece}");
                }
                _ => panic!("{piece}: {whole:?} whole, {ended:?} in pieces"),
            }
        }
        whole
    }

    /// A frame's header, a window of 2 MiB and a content checksum named,
    /// then an RLE block of 16,384 zeros that is not the last: the start of
    /// the fuzz finds of 2026-12-29 (foldtrainsys3), whose block libzstd
    /// holds and hands on over several reads into a small room.
    const HELD: [u8; 10] = [0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x02, 0x00, 0x02, 0x00];

    /// Verifies: REQ-SEC-257, REQ-SEC-12. Technique: boundary. Oracle: specification.
    #[test]
    fn a_block_s_bytes_are_handed_on_before_the_frame_after_it_is_judged_however_it_is_read() {
        // After the held block, the two finds and a block of each other
        // type, then the start of a block's header: read a byte at a time,
        // libzstd took the block after the held one as it handed on the
        // held one's last byte, and the cut header after it was judged
        // first, where read whole the bound was. The first find
        // (`zstd-flushed-before-cut`) is an RLE block of 90,622 twos and
        // two bytes of a header, shortened here to 16 twos; the second
        // (`zstd-raw-before-cut`), as its input held it after its three
        // bytes of bounds, a raw block of two bytes and one of a header; a
        // compressed block of three raw literals and no sequence.
        let after = [
            (&[0x82, 0x00, 0x00, 0x02, 0x00, 0x10][..], 16),
            (&[0x10, 0x00, 0x00, 0x00, 0x7f, 0x10][..], 2),
            (
                &[0x2c, 0x00, 0x00, 0x18, b'a', b'b', b'c', 0x00, 0x00][..],
                3,
            ),
        ];
        for (tail, length) in after {
            let frame = [&HELD[..], tail].concat();
            assert!(
                matches!(
                    one_answer(&frame, bounded(16_384)),
                    Err(Error::Expanded { limit: 16_384, .. })
                ),
                "{tail:x?}"
            );
            // Past the bound, what follows the block is the frame's cut.
            let refused = one_answer(&frame, bounded(16_384 + length)).expect_err("refused");
            assert_eq!(misframed(&refused), Some(Misframed::Cut), "{tail:x?}");
        }
        // A compressed block after the held one whose literals run past it,
        // judged by libzstd: at the bound, as past it, the frame's own word.
        let damaged = [&HELD[..], &[0x2c, 0x00, 0x00, 0xf8, b'a', b'b', b'c', 0x00]].concat();
        for limit in [16_384, u64::MAX] {
            let refused = one_answer(&damaged, bounded(limit)).expect_err("refused");
            assert!(
                matches!(refused, Error::Damaged { .. }) && misframed(&refused).is_none(),
                "{limit}: {refused:?}"
            );
        }
    }

    /// Verifies: REQ-SEC-257, REQ-SEC-12. Technique: boundary. Oracle: specification.
    #[test]
    fn a_frame_that_ends_at_the_bound_is_whole_and_what_follows_it_judged_however_it_is_read() {
        // A frame of one last RLE block of 16,384 zeros, held by libzstd as
        // the bound is reached in a small room, then bytes of no frame.
        let last = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58, 0x03, 0x00, 0x02, 0x00];
        let zeros = vec![0_u8; 16_384];
        assert_eq!(one_answer(&last, bounded(16_384)).ok(), Some(zeros.clone()));
        let followed = [&last[..], b"none of it"].concat();
        let refused = one_answer(&followed, bounded(16_384)).expect_err("refused");
        assert!(
            matches!(
                misframed(&refused),
                Some(Misframed::Header { code }) if is_error_kind(code, ZSTD_error_prefix_unknown)
            ),
            "{refused:?}"
        );
        assert!(matches!(
            one_answer(&followed, bounded(16_383)),
            Err(Error::Expanded { limit: 16_383, .. })
        ));
        // The same frame with its content checksum, the low 32 bits of
        // XXH64's of 16,384 zeros, which libzstd checks after the last
        // byte it hands on: whole at the bound; refused by libzstd where
        // the checksum is wrong; cut where it is not whole; past the bound
        // below it.
        let checked = |checksum: &[u8]| {
            [
                &[0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x03, 0x00, 0x02, 0x00][..],
                checksum,
            ]
            .concat()
        };
        let right = checked(&[0xec, 0x45, 0x2c, 0x33]);
        assert_eq!(one_answer(&right, bounded(16_384)).ok(), Some(zeros));
        let wrong = one_answer(&checked(&[0xec, 0x45, 0x2c, 0x34]), bounded(16_384));
        assert!(
            matches!(&wrong, Err(refused @ Error::Damaged { .. }) if misframed(refused).is_none()),
            "{wrong:?}"
        );
        let cut = one_answer(&checked(&[0xec, 0x45]), bounded(16_384)).expect_err("refused");
        assert_eq!(misframed(&cut), Some(Misframed::Cut));
        assert!(matches!(
            one_answer(&right, bounded(16_383)),
            Err(Error::Expanded { limit: 16_383, .. })
        ));
    }

    /// Verifies: REQ-SEC-257, REQ-SEC-14. Technique: boundary. Oracle: specification.
    #[test]
    fn every_cut_of_a_stream_is_refused_but_at_a_frame_s_end_however_it_is_read() {
        let skippable = [
            0x5f, 0x2a, 0x4d, 0x18, 0x03, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03,
        ];
        let one = zstd_frame(Zstd(3), b"one ").expect("a frame");
        let two = zstd_frame(Zstd(3), &text(3000)).expect("a frame");
        let stream = [&skippable[..], &one, &two].concat();
        let ends = [
            (skippable.len(), Vec::new()),
            (skippable.len() + one.len(), b"one ".to_vec()),
            (stream.len(), [&b"one "[..], &text(3000)].concat()),
        ];
        for cut in 0..=stream.len() {
            let whole = ends.iter().find(|(end, _)| *end == cut).map(|(_, out)| out);
            for (piece, ended) in readings(&stream[..cut], bounded(u64::MAX)) {
                if let Some(out) = whole {
                    assert_eq!(ended.ok().as_ref(), Some(out), "{cut} in {piece}");
                } else {
                    let refused = ended.expect_err("refused");
                    let said = if cut == 0 {
                        Misframed::Empty
                    } else {
                        Misframed::Cut
                    };
                    assert_eq!(misframed(&refused), Some(said), "{cut} in {piece}");
                }
            }
        }
    }

    /// Verifies: REQ-SEC-13, REQ-SEC-257. Technique: boundary. Oracle: specification.
    #[test]
    fn a_frame_is_held_to_the_window_it_names_however_it_is_read() {
        // A frame of one segment names its content size as its window: 2 MiB.
        let bytes = vec![7_u8; 2 << 20];
        let frame = zstd_frame(Zstd(3), &bytes).expect("a frame");
        let within = |memory_bytes| Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes,
        };
        for (piece, ended) in readings(&frame, within(1 << 20)) {
            let refused = ended.expect_err("refused");
            assert!(
                matches!(refused, Error::Memory { limit, .. } if limit == 1 << 20),
                "{piece}: {refused:?}"
            );
            // A refusal for memory says its bound, not the frame's bytes.
            assert_eq!(misframed(&refused), None, "{piece}");
        }
        for (piece, ended) in readings(&frame, within(2 << 20)) {
            assert_eq!(ended.ok().as_ref(), Some(&bytes), "{piece}");
        }
        // A window of 2^41 bytes, past the largest libzstd decodes, which
        // its reader of a header refuses: past every bound.
        let widest = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xf8, 0x01, 0x00, 0x00];
        for (piece, ended) in readings(&widest, within(u64::MAX)) {
            assert!(
                matches!(
                    ended,
                    Err(Error::Memory {
                        limit: u64::MAX,
                        ..
                    })
                ),
                "{piece}: {ended:?}"
            );
        }
    }

    /// Verifies: REQ-SEC-13, REQ-SEC-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_frame_of_zstandard_before_rfc_8878_is_refused_before_libzstd_decodes_it() {
        // libzstd as Debian builds it decodes it, held to no window: within
        // 1 KiB of memory, a frame naming 128 MiB.
        let within = Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: 1 << 10,
        };
        let predating = |refused: &Error| {
            matches!(
                refused,
                Error::Predating {
                    encoding: Encoding::Zstd
                }
            )
        };
        for bounds in [within, bounded(u64::MAX)] {
            for (piece, ended) in readings(ZSTANDARD_0_7, bounds) {
                let refused = ended.expect_err("refused");
                assert!(predating(&refused), "{piece}: {refused:?}");
            }
        }
        // Every version's magic number, then a byte: whole, and from an
        // input that hands on a byte at a time, the magic number read whole
        // before it is judged.
        for magic in PREDATING {
            let stream = [&magic.to_le_bytes()[..], &[0]].concat();
            let whole = decode(Zstd::default(), &stream, within).expect_err("refused");
            assert!(predating(&whole), "{magic:#x}: {whole:?}");
            let mut trickled = Decoder::new(Zstd::default(), Trickling(&stream), within);
            let refused = trickled.read(&mut [0_u8; 64]).expect_err("refused");
            let refused = Error::of(&refused).expect("a refusal");
            assert!(predating(refused), "{magic:#x}: {refused:?}");
        }
        // Bytes of no version of Zstandard are no such stream: libzstd's
        // reader of a header refuses them, however they come.
        let mut trickled = Decoder::new(Zstd::default(), Trickling(b"none of it"), within);
        let refused = trickled.read(&mut [0_u8; 64]).expect_err("refused");
        let refused = Error::of(&refused).expect("a refusal");
        assert!(
            matches!(
                misframed(refused),
                Some(Misframed::Header { code }) if is_error_kind(code, ZSTD_error_prefix_unknown)
            ),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "libzstd's streaming decoder, the frames' reading begun over it, in the \
                  decoder's tests: the owner table grants this file"
    )]
    fn a_read_into_no_room_takes_nothing_from_the_stream() {
        let frame = zstd_frame(Zstd(3), b"kept").expect("a frame");
        let mut frames = begin(
            Tapped::new(frame.as_slice()),
            bounded(4),
            zstd::stream::raw::Decoder::new(),
        )
        .expect("a decoder");
        assert_eq!(frames.read(&mut []).ok(), Some(0));
        let mut out = Vec::new();
        frames.read_to_end(&mut out).expect("read");
        assert_eq!(out, b"kept");
    }

    /// Verifies: REQ-SEC-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_zstandard_window_is_the_largest_power_of_two_within_the_memory_up_to_libzstd_s_own() {
        assert_eq!(
            [
                1 << 10,
                (1 << 11) - 1,
                1 << 11,
                PRESET_MEMORY,
                1 << 31,
                u64::MAX
            ]
            .map(window_log),
            [10, 10, 11, 27, 31, 31]
        );
    }

    /// Verifies: REQ-SEC-14. Technique: partition. Oracle: specification.
    #[test]
    fn each_refusal_of_the_frames_says_what_the_frame_did() {
        let said = [
            Misframed::Empty,
            Misframed::Cut,
            Misframed::Window {
                window: 2048,
                most: 1024,
            },
            Misframed::Short {
                named: 4096,
                decoded: 0,
            },
            Misframed::Long { named: 1500 },
            Misframed::EmptyBlock,
        ]
        .map(|misframed| io::Error::from(misframed).to_string());
        assert_eq!(
            said,
            [
                "the stream holds no frame",
                "the stream ends inside a frame",
                "a frame names a window of 2048 bytes, past the 1024 its decoder may hold",
                "a frame ends after 0 of the 4096 bytes its header names",
                "a frame decodes past the 1500 bytes its header names",
                "a frame holds a compressed block of no bytes",
            ]
        );
    }
}
