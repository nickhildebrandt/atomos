// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's answer held to the protocol and the request, and
//! its frame's memory to its seals: the client's checks, fed the messages
//! a helper of the test's says and the memory it writes. The channel, the
//! wait and the helper's end are the parent's side's, tested there
//! (`atomos_confinement`'s `tests/parent.rs`), and the real helper's in
//! `atomos-picture-loader`'s `tests/confined.rs`.

use std::os::unix::fs::FileExt as _;
use std::time::Duration;

use atomos_confinement::channel::Messages as _;
use atomos_confinement::launch;
use atomos_confinement::parent::Failure;
use atomos_metadata::Orientation;
use atomos_syscall::fs::{SealFlags, Unsealed, fcntl_add_seals, memfd_sealed};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::{Action, Instruction, SystemCall, seccomp_set_mode_filter};
use atomos_syscall::thread::set_no_new_privs;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use super::{Breach, Error, Frame, Loader, NAME, Stop, answered, frame_memory, kept};
use crate::protocol::{
    self, Answers, Colour, Dropped, Format, Header, LONGEST_MESSAGE, MAXIMUM_IMAGE_BYTES,
    Malformed, MemoryFormat, Message, Refusal, Request, Requests, Space,
};

/// A frame's header of 4 by 3 RGB pixels of a picture of 8 by 6.
fn header() -> Header {
    Header {
        format: Format::Png,
        stored_width: 8,
        stored_height: 6,
        width: 4,
        height: 3,
        stride: 12,
        memory: MemoryFormat::R8g8b8,
        space: Space::Srgb,
        more_images: true,
        dropped: None,
    }
}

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

/// The answer to `request` of `fake`, each of `calls` unsupported on the
/// program's side: the memory the program made, written and sealed as the
/// helper does, and the helper's messages, each in turn -- the deadline's
/// failure once they are all said, as the wait would end.
#[expect(
    clippy::disallowed_methods,
    reason = "a helper of the test's seals the memory it filled, as a breaching helper would"
)]
fn exchanged_where_unsupported(
    calls: &[&str],
    request: Request,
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
        answered(request, memory, &mut next)
    })
}

/// The answer to `request` of `fake`.
fn exchanged(request: Request, fake: Fake) -> Result<Frame, Stop> {
    exchanged_where_unsupported(&[], request, fake)
}

/// The answer to a request for a box of 4 by 4 of `fake`.
fn asked(fake: Fake) -> Result<Frame, Stop> {
    exchanged(Request::fitted(4, 4, Colour::Native).expect("a box"), fake)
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
/// seals and the frame's stride times its height.
#[test]
fn a_frame_written_into_the_programs_memory_is_sealed_by_the_program_and_handed_over_whole() {
    let pixels: Vec<u8> = (0..36).collect();
    let frame =
        asked(fake(&pixels, vec![no_metadata(), Message::Frame(header())])).expect("a frame");
    assert_eq!(*frame.header(), header());
    assert_eq!(frame.orientation(), Orientation::UPRIGHT);
    assert_eq!(frame.pixels().expect("its pixels"), pixels);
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
    let request = Request::fitted(4, 4, Colour::Native).expect("a box");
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
    let larger = Header {
        width: 8,
        height: 6,
        stride: 24,
        ..header()
    };
    assert!(matches!(
        breach(asked(fake(
            &[0; 144],
            vec![no_metadata(), Message::Frame(larger)]
        ))),
        Breach::Size {
            width: 8,
            height: 6,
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

#[test]
fn the_whole_picture_and_a_space_asked_for_are_held_to() {
    let pixels = [0; 36];
    let whole = exchanged(
        Request::whole(Colour::Native),
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    );
    assert!(matches!(
        breach(whole),
        Breach::Size {
            expected_width: 8,
            ..
        }
    ));
    let request = Request::fitted(4, 4, Colour::Into(Space::DisplayP3)).expect("a box");
    let other = exchanged(
        request,
        fake(&pixels, vec![no_metadata(), Message::Frame(header())]),
    );
    assert!(matches!(breach(other), Breach::Space));
    // A turned picture's box is turned: 4 by 8 shown is 8 by 4 stored.
    let turned = Orientation::of_exif(6).expect("a value of EXIF's");
    let block = protocol::metadata(turned);
    let request = Request::fitted(4, 8, Colour::Native).expect("a box");
    let turned_frame = || {
        Message::Frame(Header {
            stored_width: 8,
            stored_height: 6,
            width: 5,
            height: 4,
            stride: 15,
            ..header()
        })
    };
    let frame = exchanged(
        request,
        fake(&[0; 60], vec![Message::Metadata(block), turned_frame()]),
    )
    .expect("a turned frame");
    assert_eq!((frame.header().width, frame.header().height), (5, 4));
    assert_eq!(frame.orientation(), turned);
    // Unturned, the same box fits the picture at 4 by 3.
    let unturned = exchanged(request, fake(&[0; 60], vec![no_metadata(), turned_frame()]));
    assert!(matches!(
        breach(unturned),
        Breach::Size {
            width: 5,
            height: 4,
            expected_width: 4,
            expected_height: 3
        }
    ));
}

/// Verifies: attack-r30-1, the request's bound held by the program too.
/// Technique: boundary value analysis at the request's mebibyte. Oracle:
/// the header's stride times its height against the request's bytes.
#[test]
fn a_whole_frame_past_the_bytes_its_request_holds_is_the_breach() {
    let most = std::num::NonZeroU16::MIN;
    let request = Request::whole(Colour::Native).holding_at_most(most);
    // 592 rows of 1,770 bytes: 1,047,840, within 1,048,576 ...
    let within = Header {
        stored_width: 590,
        stored_height: 592,
        width: 590,
        height: 592,
        stride: 1_770,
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

#[test]
fn a_picture_longer_than_the_helper_reads_is_refused_before_a_start() {
    let picture = tempfile::NamedTempFile::new().expect("a file");
    picture
        .as_file()
        .set_len(MAXIMUM_IMAGE_BYTES + 1)
        .expect("lengthened");
    match Loader::start(
        std::path::Path::new("/nonexistent/atomos-picture-loader"),
        picture.path(),
    ) {
        Err(Error::File(launch::Input::TooLarge { bytes, .. })) => {
            assert_eq!(bytes, MAXIMUM_IMAGE_BYTES + 1);
        }
        other => panic!("not refused as too large: {other:?}"),
    }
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
    let request = Request::fitted(4, 4, Colour::Native).expect("a box");
    match exchanged_where_unsupported(
        &["fstat", "newfstatat", "statx"],
        request,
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
    let request = Request::fitted(4, 4, Colour::Native).expect("a box");
    let answered = exchanged_where_unsupported(
        &["fcntl"],
        request,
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
            "it brought a frame of 1 by 2 pixels, not the 3 by 4 asked for",
        ),
        (
            Breach::Space,
            "it brought a frame in another space than asked for",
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
