// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's answer held to the protocol and the request, and
//! its frame's memory to its seals: the client's checks, fed the messages
//! a helper of the test's says and the memory it writes. The channel, the
//! wait and the helper's end are the parent's side's, tested there
//! (`atomos_confinement`'s `tests/parent.rs`), and the real helper's in
//! `atomos-picture-loader`'s `tests/confined.rs`; the `Loader`'s whole
//! exchange with a stand-in for the helper is this crate's
//! `tests/loader.rs`.

use std::os::unix::fs::FileExt as _;
use std::time::Duration;

use atomos_confinement::channel::Messages as _;
use atomos_confinement::launch;
use atomos_confinement::parent::Failure;
use atomos_metadata::Orientation;
use atomos_raster::{
    Alpha, Channels, ChromaLocation, CodePoints, ColourPrimaries, Layout, MatrixCoefficients,
    Planar, Region, Sample, Subsampling, TransferCharacteristics,
};
use atomos_syscall::fs::{SealFlags, Unsealed, fcntl_add_seals, memfd_sealed};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::{Action, Instruction, SystemCall, seccomp_set_mode_filter};
use atomos_syscall::thread::set_no_new_privs;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use super::{Breach, Error, Frame, Loader, NAME, Stop, answered, frame_memory, kept};
use crate::protocol::{
    self, Answers, Colour, Dropped, Format, Header, LONGEST_MESSAGE, Malformed, Message, Pixels,
    Refusal, Request, Requests,
};

/// A frame's header of 4 by 3 RGB pixels of sRGB, a picture of 8 by 6
/// decoded at a half.
fn header() -> Header {
    Header {
        format: Format::Png,
        stored_width: 8,
        stored_height: 6,
        region: Region::whole(8, 6),
        reduction: 2,
        width: 4,
        height: 3,
        layout: Layout::Interleaved(Channels::Rgb),
        sample: Sample::U8,
        alpha: Alpha::None,
        colour: CodePoints::SRGB,
        more_images: true,
        dropped: None,
    }
}

/// The same frame as planes of BT.601's Y'CbCr at 4:2:0: twelve bytes of
/// luma and four of each chroma.
fn planar() -> Header {
    Header {
        layout: Layout::Planar(Planar {
            subsampling: Subsampling::Chroma420,
            siting: ChromaLocation::Left,
            alpha: false,
        }),
        colour: CodePoints {
            matrix: MatrixCoefficients::Bt470Bg,
            ..CodePoints::SRGB
        },
        ..header()
    }
}

/// Finished pixels in the picture's own space.
const NATIVE: Pixels = Pixels::Finished(Colour::Native);

/// Every seal.
fn sealed() -> SealFlags {
    SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL
}

/// A helper of the test's: what it writes into the memory its request
/// brought, the seals it then gives the memory itself, and what it says.
struct Fake {
    written: Vec<u8>,
    seals: SealFlags,
    said: Vec<Message>,
}

/// A helper that writes `written` into the memory and says `said`.
fn fake(written: &[u8], said: Vec<Message>) -> Fake {
    Fake {
        written: written.to_vec(),
        seals: SealFlags::empty(),
        said,
    }
}

/// `exchange`'s answer, on a thread of its own on which each of `calls`
/// fails as one the kernel does not have (`ENOSYS`): a seccomp filter of
/// that thread alone, so that the program's own calls fail where nothing
/// else would make them.
fn answered_where_unsupported<T: Send>(calls: &[&str], exchange: impl FnOnce() -> T + Send) -> T {
    let mut filter = vec![Instruction::load_system_call()];
    for call in calls {
        let call: SystemCall = call.parse().expect("a call the kernel knows");
        filter.push(Instruction::jump_if_equal(call.number(), 0, 1));
        filter.push(Instruction::give(Action::Unsupported));
    }
    filter.push(Instruction::give(Action::Allow));
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                if !calls.is_empty() {
                    set_no_new_privs(true).expect("no new privileges for the thread");
                    seccomp_set_mode_filter(&filter).expect("the thread's filter");
                }
                exchange()
            })
            .join()
            .expect("the exchange")
    })
}

/// The answer to `request` of `fake`, of at most `most` bytes, each of
/// `calls` unsupported on the program's side: the memory the program made,
/// written and sealed as the helper does, and the helper's messages, each
/// in turn -- the deadline's failure once they are all said, as the wait
/// would end.
#[expect(
    clippy::disallowed_methods,
    reason = "a helper of the test's seals the memory it filled, as a breaching helper would"
)]
fn exchanged_where_unsupported(
    calls: &[&str],
    request: Request,
    most: u64,
    fake: Fake,
) -> Result<Frame, Stop> {
    let memory = frame_memory().expect("a memory");
    memory.write_all_at(&fake.written, 0).expect("written");
    if !fake.seals.is_empty() {
        fcntl_add_seals(&memory, fake.seals).expect("sealed by the helper");
    }
    let mut said = fake.said.into_iter();
    answered_where_unsupported(calls, move || {
        let mut next = || {
            said.next().ok_or(Failure::Deadline {
                helper: NAME,
                within: Duration::ZERO,
            })
        };
        answered(request, most, memory, &mut next)
    })
}

/// The answer to `request` of `fake`, of any length.
fn exchanged(request: Request, fake: Fake) -> Result<Frame, Stop> {
    exchanged_where_unsupported(&[], request, u64::MAX, fake)
}

/// The answer to a request for a box of 4 by 4 of `fake`.
fn asked(fake: Fake) -> Result<Frame, Stop> {
    exchanged(Request::fitted(4, 4, NATIVE).expect("a box"), fake)
}

/// The breach an answer stopped at.
fn breach(answered: Result<Frame, Stop>) -> Breach {
    match answered {
        Err(Stop::Breach(breach)) => breach,
        other => panic!("no breach: {other:?}"),
    }
}

/// The metadata message of a picture shown upright: its empty block.
fn no_metadata() -> Message {
    Message::Metadata(Vec::new())
}

/// Verifies: REQ-PAINT-9. Technique: state transition -- the memory made,
/// written by the helper, sealed by the program, read. Oracle: `fcntl(2)`'s
/// seals and the frame's packed length, its planes one after another
/// without padding (`Header::length`).
#[test]
fn a_frame_written_into_the_programs_memory_is_sealed_by_the_program_and_handed_over_whole() {
    let pixels: Vec<u8> = (0..36).collect();
    let frame =
        asked(fake(&pixels, vec![no_metadata(), Message::Frame(header())])).expect("a frame");
    assert_eq!(*frame.header(), header());
    assert_eq!(frame.orientation(), Orientation::UPRIGHT);
    assert_eq!(frame.pixels().expect("its pixels"), pixels);
    let raster = frame.raster().expect("its raster");
    assert_eq!(raster.form(), &header().form());
    assert_eq!(raster.row(0, 2), Some(&pixels[24..36]));
    assert_eq!(
        atomos_syscall::fs::fcntl_get_seals(frame.memory()).expect("its seals"),
        sealed()
    );
    assert!(
        frame.memory().write_at(&[9], 0).is_err(),
        "a sealed byte written"
    );
    assert!(
        frame.memory().set_len(8).is_err(),
        "a sealed memory shortened"
    );
}

/// Verifies: REQ-PAINT-9, decision 0350. Technique: equivalence
/// partitioning. Oracle: the protocol -- a request carries its memory, a
/// regular file, beside it; an answer carries none; each is as long as its
/// kind at most.
#[test]
fn a_request_carries_its_memory_and_an_answer_none() {
    let request = Request::fitted(4, 4, NATIVE).expect("a box");
    assert_eq!(
        Requests::descriptors(&request),
        [atomos_syscall::fs::FileType::RegularFile]
    );
    assert_eq!(Requests::read(&request.bytes()).ok(), Some(request));
    assert_eq!(Answers::descriptors(&no_metadata()), []);
    assert_eq!(Answers::LONGEST, LONGEST_MESSAGE);
    assert_eq!(
        Answers::read(&no_metadata().bytes()).ok(),
        Some(no_metadata())
    );
    assert!(matches!(
        Answers::read(b"ATPI\x09"),
        Err(Malformed::Tag { .. } | Malformed::Length { .. })
    ));
}

/// Verifies: REQ-PAINT-9. Technique: decision table over each breach of
/// the protocol and of the request, a memory the program cannot seal and
/// one of another length among them. Oracle: the breach the protocol
/// names for each.
#[test]
fn a_frame_breaking_the_protocol_or_the_request_is_refused_with_the_breach() {
    let pixels = [0; 36];
    assert!(matches!(
        breach(asked(fake(&pixels, vec![Message::Frame(header())]))),
        Breach::Unannounced
    ));
    assert!(matches!(
        breach(asked(fake(&pixels, vec![no_metadata(), no_metadata()]))),
        Breach::Repeated
    ));
    // A picture of 16 by 12 at an eighth is 2 by 2: no frame that holds
    // the box's fit of 4 by 3.
    let smaller = Header {
        stored_width: 16,
        stored_height: 12,
        region: Region::whole(16, 12),
        reduction: 8,
        width: 2,
        height: 2,
        ..header()
    };
    assert!(matches!(
        breach(asked(fake(
            &[0; 12],
            vec![no_metadata(), Message::Frame(smaller)]
        ))),
        Breach::Size {
            width: 2,
            height: 2,
            expected_width: 4,
            expected_height: 3
        }
    ));
    // A helper that sealed the memory against further seals keeps the
    // program from sealing it against writes.
    let mut sealing = fake(&pixels, vec![no_metadata(), Message::Frame(header())]);
    sealing.seals = SealFlags::SEAL;
    assert!(matches!(breach(asked(sealing)), Breach::Unsealable));
    assert!(matches!(
        breach(asked(fake(
            &[0; 35],
            vec![no_metadata(), Message::Frame(header())]
        ))),
        Breach::Length {
            length: 35,
            expected: 36
        }
    ));
}

/// Verifies: REQ-PAINT-9. Technique: boundary value analysis -- a frame of
/// the most bytes the program takes and one a byte past it, and a frame of
/// 2 GiB answered at its own scale for a box of 4 by 4. Oracle: decision
/// 0247 as amended 2026-12-31 -- the helper resizes nothing, so the program
/// bounds the frame it reads: one past the bound is refused with its
/// length before its memory is sealed or read, and the helper kept.
#[test]
fn a_frame_past_the_most_the_program_takes_is_refused_before_its_memory_is_sealed() {
    let request = Request::fitted(4, 4, NATIVE).expect("a box");
    let pixels: Vec<u8> = (0..36).collect();
    let taken = exchanged_where_unsupported(
        &[],
        request,
        36,
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    )
    .expect("a frame of the most bytes taken");
    assert_eq!(taken.pixels().expect("its pixels"), pixels);
    // A byte past the bound: refused, though the helper's memory is of
    // another length and sealed against the program's seals, which the
    // program would otherwise have found first.
    let mut past = fake(&[0; 35], vec![no_metadata(), Message::Frame(header())]);
    past.seals = SealFlags::SEAL;
    assert!(matches!(
        exchanged_where_unsupported(&[], request, 35, past),
        Err(Stop::Larger(36))
    ));
    // A picture of 16,384 by 16,384 answered at its own scale in RGBA of
    // sixteen bits, which the reduction's check lets through for any box:
    // 2 GiB the program never reads.
    let whole = Header {
        stored_width: 16_384,
        stored_height: 16_384,
        region: Region::whole(16_384, 16_384),
        reduction: 1,
        width: 16_384,
        height: 16_384,
        layout: Layout::Interleaved(Channels::Rgba),
        sample: Sample::U16_WHOLE,
        alpha: Alpha::Straight,
        ..header()
    };
    assert_eq!(whole.length(), 1 << 31);
    assert!(matches!(
        exchanged_where_unsupported(
            &[],
            request,
            4096 * 4096 * 4,
            fake(&[], vec![no_metadata(), Message::Frame(whole)])
        ),
        Err(Stop::Larger(length)) if length == 1 << 31
    ));
}

/// Verifies: REQ-PAINT-9. Technique: decision table over the size and the
/// finished pixels asked for. Oracle: decision 0247 §4 as decision 0421
/// amends it -- the whole picture at its own scale, and finished pixels in
/// the space asked for, of no planes.
#[test]
fn the_size_and_the_finished_pixels_asked_for_are_held_to() {
    let pixels = [0; 36];
    let whole = exchanged(
        Request::whole(NATIVE).expect("whole"),
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    );
    assert!(matches!(
        breach(whole),
        Breach::Size {
            width: 4,
            height: 3,
            expected_width: 8,
            expected_height: 6
        }
    ));
    let request = Request::fitted(4, 4, Pixels::Finished(Colour::Into(CodePoints::DISPLAY_P3)))
        .expect("a box");
    let other = exchanged(
        request,
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    );
    assert!(matches!(breach(other), Breach::Colour));
    // The picture's own space is one of three.
    let linear = Header {
        colour: CodePoints {
            transfer: TransferCharacteristics::Linear,
            ..CodePoints::SRGB
        },
        ..header()
    };
    assert!(matches!(
        breach(asked(fake(
            &pixels,
            vec![no_metadata(), Message::Frame(linear)]
        ))),
        Breach::Colour
    ));
    // Finished pixels are no planes.
    assert!(matches!(
        breach(asked(fake(
            &[0; 20],
            vec![no_metadata(), Message::Frame(planar())]
        ))),
        Breach::Layout
    ));
}

/// Verifies: REQ-PAINT-9. Technique: decision table over the planes'
/// colour, sample and subsampling. Oracle: decision 0247 §4 as decision
/// 0421 amends it -- planes are taken as the decoder made them, their
/// primaries and transfer said, and only where a program converts them.
#[test]
fn planes_are_taken_where_their_colour_is_said_and_converted() {
    // Planes are taken as the decoder made them, their primaries and
    // transfer said.
    let planes = Request::fitted(4, 4, Pixels::Planes).expect("a box");
    let made = exchanged(
        planes,
        fake(&[0; 20], vec![no_metadata(), Message::Frame(planar())]),
    );
    assert_eq!(*made.expect("planes").header(), planar());
    let unsaid = Header {
        colour: CodePoints {
            primaries: ColourPrimaries::Unspecified,
            ..planar().colour
        },
        ..planar()
    };
    let unsaid = exchanged(
        planes,
        fake(&[0; 20], vec![no_metadata(), Message::Frame(unsaid)]),
    );
    assert!(matches!(breach(unsaid), Breach::Colour));
    // Planes no program converts: of floats, or the identity's
    // subsampled; the identity's whole are taken, and so is an
    // interleaved frame, the pixels of a decoder that makes no planes.
    let floats = Header {
        sample: Sample::F32,
        ..planar()
    };
    let identity = Header {
        colour: CodePoints::SRGB,
        ..planar()
    };
    let whole = Header {
        layout: Layout::Planar(Planar {
            subsampling: Subsampling::Chroma444,
            siting: ChromaLocation::Left,
            alpha: false,
        }),
        ..identity
    };
    for (header, bytes, taken) in [
        (floats, 80, false),
        (identity, 20, false),
        (whole, 36, true),
        (header(), 36, true),
    ] {
        let answer = exchanged(
            planes,
            fake(&vec![0; bytes], vec![no_metadata(), Message::Frame(header)]),
        );
        if taken {
            assert_eq!(*answer.expect("taken").header(), header);
        } else {
            assert!(matches!(breach(answer), Breach::Layout), "{header:?}");
        }
    }
}

/// Verifies: REQ-PAINT-9. Technique: decision table over the region and
/// the orientation. Oracle: decision 0247 §4 as decision 0421 amends it --
/// the frame of the region asked for, and a turned picture's box turned
/// before the reduction is chosen.
#[test]
fn the_region_and_a_turned_box_are_held_to() {
    let pixels = [0; 36];
    // A frame of another region than asked for.
    let corner = Region {
        x: 0,
        y: 0,
        width: 4,
        height: 4,
    };
    let cornered = exchanged(
        Request::fitted(4, 4, NATIVE)
            .expect("a box")
            .of_region(corner)
            .expect("a region"),
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    );
    assert!(matches!(
        breach(cornered),
        Breach::Region { region, expected }
            if region == Region::whole(8, 6) && expected == corner
    ));
    // A turned picture's box is turned: 4 by 8 shown is 8 by 4 stored,
    // which a picture of 8 by 6 fits at 5 by 4 -- held by the frame at its
    // own scale, not at a half.
    let turned = Orientation::of_exif(6).expect("a value of EXIF's");
    let block = protocol::metadata(turned);
    let request = Request::fitted(4, 8, NATIVE).expect("a box");
    let whole_scale = Header {
        reduction: 1,
        width: 8,
        height: 6,
        ..header()
    };
    let frame_turned = exchanged(
        request,
        fake(
            &[0; 144],
            vec![
                Message::Metadata(block.clone()),
                Message::Frame(whole_scale),
            ],
        ),
    )
    .expect("a turned frame");
    assert_eq!(
        (frame_turned.header().width, frame_turned.header().height),
        (8, 6)
    );
    assert_eq!(frame_turned.orientation(), turned);
    let halved = exchanged(
        request,
        fake(
            &pixels,
            vec![Message::Metadata(block), Message::Frame(header())],
        ),
    );
    assert!(matches!(
        breach(halved),
        Breach::Size {
            width: 4,
            height: 3,
            expected_width: 5,
            expected_height: 4
        }
    ));
    // Unturned, the same box fits the picture at 4 by 3, which the half
    // holds.
    let unturned = exchanged(
        request,
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    );
    assert_eq!(*unturned.expect("an unturned frame").header(), header());
}

/// Verifies: attack-r30-1, the request's bound held by the program too.
/// Technique: boundary value analysis at the request's mebibyte. Oracle:
/// the frame's packed bytes -- three a pixel, no padding -- against the
/// request's.
#[test]
fn a_whole_frame_past_the_bytes_its_request_holds_is_the_breach() {
    let most = std::num::NonZeroU16::MIN;
    let request = Request::whole(NATIVE).expect("whole").holding_at_most(most);
    // 592 rows of 1,770 bytes: 1,047,840, within 1,048,576 ...
    let within = Header {
        stored_width: 590,
        stored_height: 592,
        region: Region::whole(590, 592),
        reduction: 1,
        width: 590,
        height: 592,
        ..header()
    };
    let frame = exchanged(
        request,
        fake(
            &vec![0; 1_770 * 592],
            vec![no_metadata(), Message::Frame(within)],
        ),
    )
    .expect("a frame within the bound");
    assert_eq!(frame.header().length(), 1_047_840);
    // ... and a row more past it, the frame's memory never read.
    let past = Header {
        stored_height: 593,
        region: Region::whole(590, 593),
        height: 593,
        ..within
    };
    assert!(matches!(
        breach(exchanged(
            request,
            fake(&[0; 1], vec![no_metadata(), Message::Frame(past)])
        )),
        Breach::Bound {
            length: 1_049_610,
            most: 1_048_576
        }
    ));
}

#[test]
fn a_refusal_unreadable_metadata_and_a_helper_that_failed_are_said() {
    assert!(matches!(
        asked(fake(&[], vec![Message::Refused(Refusal::Memory)])),
        Err(Stop::Refused(Refusal::Memory))
    ));
    // A block that names no orientation: the upright value written, one
    // outside EXIF's, an EXIF block as the helper wrote it before decision
    // 0315.
    for block in [&[1][..], &[9], b"II*\0\xff"] {
        assert!(
            matches!(
                breach(asked(fake(&[], vec![Message::Metadata(block.to_vec())]))),
                Breach::Metadata
            ),
            "{block:?}"
        );
    }
    // The longest metadata reads whole: its block reaches the orientation's
    // reader, which finds no orientation in noughts.
    let mut longest = no_metadata().bytes();
    longest.resize(LONGEST_MESSAGE, 0);
    let message = Answers::read(&longest).expect("the longest message");
    assert!(matches!(
        breach(asked(fake(&[], vec![message]))),
        Breach::Metadata
    ));
    // A helper that fails before it answers: its failure, as the parent's
    // side said it.
    assert!(matches!(
        asked(fake(&[], Vec::new())),
        Err(Stop::Failed(Failure::Deadline { .. }))
    ));
}

/// The program's own memory, made before the request is sent: where the
/// kernel refuses to make it, that is said as the memory's failure, and no
/// request is sent.
#[test]
fn a_memory_the_program_cannot_make_is_said() {
    match answered_where_unsupported(&["memfd_create"], frame_memory) {
        Err(Error::Memory(error)) => {
            assert_eq!(error.raw_os_error(), Some(Errno::NOSYS.raw_os_error()));
        }
        other => panic!("not the memory's failure: {other:?}"),
    }
}

/// The memory's length, read once it is sealed: where the kernel refuses
/// to say it, that is said as the memory's failure, not taken for a
/// length.
#[test]
fn a_memory_whose_length_the_kernel_does_not_say_is_said_as_the_memorys_failure() {
    let pixels = [0; 36];
    let request = Request::fitted(4, 4, NATIVE).expect("a box");
    match exchanged_where_unsupported(
        &["fstat", "newfstatat", "statx"],
        request,
        u64::MAX,
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    ) {
        Err(Stop::Memory(error)) => {
            assert_eq!(error.raw_os_error(), Some(Errno::NOSYS.raw_os_error()));
        }
        other => panic!("not the memory's failure: {other:?}"),
    }
}

/// Verifies: REQ-PAINT-9. Technique: fault injection -- the program's seal
/// refused by the kernel (`fcntl(2)` unsupported on its thread), of a
/// memory one byte short of the frame. Oracle: REQ-PAINT-9's order: the
/// memory is sealed before its length is read, so that the length judged
/// is one no helper can change after, and a seal the kernel refuses is the
/// breach said, never the length.
#[test]
fn a_memory_is_sealed_before_its_length_is_read_and_a_refused_seal_is_the_breach() {
    let request = Request::fitted(4, 4, NATIVE).expect("a box");
    let answered = exchanged_where_unsupported(
        &["fcntl"],
        request,
        u64::MAX,
        fake(&[0; 35], vec![no_metadata(), Message::Frame(header())]),
    );
    assert!(matches!(breach(answered), Breach::Unsealable));
}

#[test]
fn bytes_are_copied_and_sealed_before_the_helper_is_started() {
    // No helper at the path: the copy was made and sealed, and the start
    // is what failed.
    match Loader::start_copied(
        std::path::Path::new("/nonexistent/atomos-picture-loader"),
        b"\x89PNG\r\n\x1a\n",
    ) {
        Err(Error::Helper(Failure::Start {
            source: launch::Error::Start { source, .. },
            ..
        })) => {
            assert_eq!(source, Errno::NOENT);
        }
        other => panic!("not refused at the start: {other:?}"),
    }
}

#[test]
fn a_helper_started_again_reads_the_picture_from_its_start_or_says_it_cannot() {
    // A picture whose descriptor cannot be moved back to its start -- a
    // pipe --: no helper is started on it.
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    let input = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
    let mut held = atomos_confinement::parent::Kept::new(Duration::MAX);
    let started = kept(
        &mut held,
        std::path::Path::new("/bin/true"),
        &input,
        std::time::Instant::now(),
    );
    match started {
        Err(Error::Again(error)) => {
            assert_eq!(error.kind(), std::io::ErrorKind::NotSeekable, "ESPIPE");
        }
        other => panic!("not refused: {:?}", other.map(|_| ())),
    }
    assert!(!held.is_kept());
    // A file read through is read from its start again by the next.
    let copy = memfd_sealed("picture", b"picture").expect("a copy");
    std::io::Read::read_to_end(&mut &copy, &mut Vec::new()).expect("read through");
    let mut loader = Loader {
        program: std::path::PathBuf::from("/bin/true"),
        input: copy,
        kept: atomos_confinement::parent::Kept::new(Duration::MAX),
        buffer: Vec::new(),
        said_dropped: false,
    };
    let helper = kept(
        &mut loader.kept,
        &loader.program,
        &loader.input,
        std::time::Instant::now(),
    );
    assert!(helper.is_ok());
    let offset = std::io::Seek::stream_position(&mut &loader.input).expect("its offset");
    assert_eq!(offset, 0);
    assert!(loader.pidfd().is_some());
    // Kept for the loader's life: no idle time ends it.
    assert_eq!(loader.kept.idle_until(), None);
    let ended = loader.end().expect("ended");
    assert!(
        matches!(
            ended,
            Some(ChildStatus::Exited(0) | ChildStatus::Killed(Signal::KILL))
        ),
        "{ended:?}"
    );
}

#[test]
fn every_error_and_breach_says_itself() {
    for (breach, said) in [
        (
            Breach::Unannounced,
            "it brought a frame before its metadata",
        ),
        (Breach::Repeated, "it brought its metadata twice"),
        (
            Breach::Size {
                width: 1,
                height: 2,
                expected_width: 3,
                expected_height: 4,
            },
            "it brought a frame of 1 by 2 pixels, which does not hold the 3 by 4 asked for",
        ),
        (
            Breach::Region {
                region: Region::whole(1, 1),
                expected: Region::whole(2, 2),
            },
            "it brought a frame of the region 1 by 1 at 0, 0, not of 2 by 2 at 0, 0",
        ),
        (
            Breach::Layout,
            "it brought finished pixels of another layout",
        ),
        (
            Breach::Colour,
            "it brought a frame in another colour than asked for",
        ),
        (
            Breach::Unsealable,
            "it left the frame's memory where it cannot be sealed",
        ),
        (
            Breach::Length {
                length: 1,
                expected: 2,
            },
            "it brought a frame of 1 bytes, whose header says 2",
        ),
        (
            Breach::Message(Malformed::Magic),
            "its message does not read",
        ),
    ] {
        assert_eq!(breach.to_string(), said);
    }
    assert_eq!(
        Error::Copy(Unsealed::Written(std::io::Error::from(Errno::NOSPC))).to_string(),
        "the picture could not be copied for the decode helper"
    );
    assert_eq!(
        Error::Again(std::io::Error::other("a pipe")).to_string(),
        "the picture could not be handed again to another decode helper"
    );
    assert_eq!(
        Error::Memory(std::io::Error::other("none")).to_string(),
        "the frame's memory could not be made or checked"
    );
    assert_eq!(
        Error::Helper(Failure::Ended {
            helper: NAME,
            ending: launch::Ending(ChildStatus::Killed(Signal::SYS))
        })
        .to_string(),
        "the decode helper ended before it answered: its filter ended it at a system call off \
         its list (SIGSYS)"
    );
    assert_eq!(
        Error::Helper(Failure::Deadline {
            helper: NAME,
            within: Duration::ZERO
        })
        .to_string(),
        "the decode helper had not answered within 0ns, and was ended"
    );
    assert_eq!(
        Error::Refused {
            refusal: Refusal::Memory
        }
        .to_string(),
        "the decode helper made no frame: the frame could not be written into its memory"
    );
    assert_eq!(
        Error::Larger {
            length: 36,
            most: 35
        }
        .to_string(),
        "the decode helper's frame of 36 bytes is larger than the 35 taken"
    );
}

/// Verifies: REQ-COLOUR-13. Technique: state-transition. Oracle:
/// specification (03-colouradopt3 (e), "detect and warn"): what the helper
/// says it dropped is said to the journal as a warning naming the
/// picture's format and why, once for the picture -- not again for its
/// next frame, nor for a frame that dropped nothing.
#[test]
fn what_the_helper_dropped_is_said_once_for_the_picture() {
    use atomos_journal::message::picture::PICTURE_PART_DROPPED;
    use atomos_journal::{Priority, Recording};

    let copy = memfd_sealed("picture", b"picture").expect("a copy");
    let mut loader = Loader {
        program: std::path::PathBuf::from("/bin/true"),
        input: copy,
        kept: atomos_confinement::parent::Kept::new(Duration::MAX),
        buffer: Vec::new(),
        said_dropped: false,
    };
    let mut journal = Recording::default();
    loader.say_dropped(&header(), &mut journal);
    assert!(journal.entries.is_empty(), "nothing dropped, nothing said");
    let dropped = |dropped| Header {
        dropped: Some(dropped),
        ..header()
    };
    loader.say_dropped(&dropped(Dropped::ProfileBound), &mut journal);
    loader.say_dropped(&dropped(Dropped::ProfileTable), &mut journal);
    loader.say_dropped(&header(), &mut journal);
    let said = journal.of(&PICTURE_PART_DROPPED);
    assert_eq!(said.len(), 1, "{:?}", journal.entries);
    assert_eq!(said[0].priority, Priority::Warning);
    assert_eq!(
        said[0].text,
        "a PNG picture was shown without a part of its file: its ICC profile is longer than a \
         profile may be"
    );
    assert_eq!(journal.entries.len(), 1);
}
