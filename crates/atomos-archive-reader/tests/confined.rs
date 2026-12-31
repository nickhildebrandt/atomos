// SPDX-License-Identifier: GPL-3.0-or-later

//! The archive reader's list of system calls, the trace of its reference
//! work, what each layer and limit of its confinement refuses, and the
//! engine's deadline and its Stop (decision 0139, decision 0114 as amended
//! 2026-12-20, rules R22.52).
//!
//! The helper of these tests is this binary itself, started as the probe:
//! its `main` takes its descriptors as the reader does, lays the layers it
//! is told -- the reader's own (`atomos_archive_reader::confine`), the same
//! with a list of every call for the trace, or some of them -- and then
//! does the reader's work (`atomos_archive_reader::work`) and, once that
//! has ended, ends as the reader's program does; or it makes an attack,
//! says what came of it on its channel and waits there until the test ends
//! it. Each breaker runs its attack under the layer that refuses it and,
//! as its control, without that layer, where it succeeds. Started under a
//! name of its own -- linked as `silent`, `endless`, `deaf`, `overlong`,
//! `truncated` or `scripted` -- it is a reader that, confined as the
//! reader is, answers nothing, answers progress for ever, lists many
//! entries and then reads no request more, gives an entry more data or
//! less than it listed, or answers as its archive, a script, says: what
//! the engine's deadline, its Stop and its checks are held to. The
//! scripted reader's tests partition what a reader may answer out of
//! turn, one case of each answer the engine refuses at each step, each
//! oracle the refusal said.
//!
//! The list is `data/system-calls`, compiled into the reader:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work,
//! and a call the work starts to make that the list does not hold fails
//! `the_list_is_the_trace_of_the_work` until it is.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_archive::zip::{Encryption, Kind as ZipKind, Method, Stored, System};
use atomos_archive_manager_model::codec::Level;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::error::Error;
use atomos_archive_manager_model::extraction::{self, Request as Extraction};
use atomos_archive_manager_model::format::{Compression, Container, Format};
use atomos_archive_manager_model::protocol::{
    self, Answer, MAXIMUM_MESSAGE, Member, MemberKind, Mode, Named, Record, Request,
};
use atomos_archive_manager_model::reading::{self, Breach, Failure, Reader};
use atomos_archive_manager_model::time::Utc;
use atomos_archive_manager_model::writing;
use atomos_archive_reader::{LIMITS, system_calls};
use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, forbid_privileges, limit_resources, restrict_access, restrict_system_calls,
};
use atomos_confinement::runnable::Asked;
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, recv, recvmsg, send, sendmsg,
    shutdown_reading, socketpair,
};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The name that makes this binary a reader that answers nothing.
const SILENT: &str = "silent";

/// The name that makes this binary a reader that answers progress for ever.
const ENDLESS: &str = "endless";

/// The name that makes this binary a reader that lists [`DEAF_ENTRIES`]
/// entries and then reads no request more.
const DEAF: &str = "deaf";

/// The names that make this binary a reader that lists one file of
/// [`LIED_SIZE`] bytes and gives it more data than that, or less.
const OVERLONG: &str = "overlong";
const TRUNCATED: &str = "truncated";

/// The name that makes this binary a reader that answers as its archive
/// says ([`scripted`]).
const SCRIPTED: &str = "scripted";

/// The size the lying readers list their file with.
const LIED_SIZE: usize = 4;

/// The data a lying reader gives, as much as twice its listed size.
const LIED: [u8; LIED_SIZE * 2] = [b'x'; LIED_SIZE * 2];

/// The entries the deaf reader lists: a test of every one of them is a
/// Choose of 320,000 bytes, more than a socket's default send buffer of
/// 212,992 bytes holds.
const DEAF_ENTRIES: u64 = 40_000;

/// The list's file, which a blessed run writes.
const LIST_FILE: &str = "data/system-calls";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    let named = std::env::current_exe().ok().and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    match named.as_deref() {
        Some(SILENT) => probe(&["reader".to_owned(), "silent".to_owned()]),
        Some(ENDLESS) => probe(&["reader".to_owned(), "endless".to_owned()]),
        Some(DEAF) => probe(&["reader".to_owned(), "deaf".to_owned()]),
        Some(OVERLONG) => probe(&["reader".to_owned(), "overlong".to_owned()]),
        Some(TRUNCATED) => probe(&["reader".to_owned(), "truncated".to_owned()]),
        Some(SCRIPTED) => probe(&["reader".to_owned(), "scripted".to_owned()]),
        _ => {}
    }
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    atomos_test_harness::main(Threads::Asked, |_| trials())
}

/// The tests, in their order.
fn trials() -> Vec<Trial> {
    vec![
        Trial::test(
            "the_list_is_the_trace_of_the_work",
            the_list_is_the_trace_of_the_work,
        ),
        Trial::test(
            "the_reference_work_runs_under_the_reader_s_own_list",
            the_reference_work_runs_under_the_reader_s_own_list,
        ),
        Trial::test(
            "the_probe_ends_its_work_as_the_reader_s_program_does",
            the_probe_ends_its_work_as_the_reader_s_program_does,
        ),
        Trial::test(
            "landlock_refuses_the_reader_a_file_and_without_it_the_file_opens",
            landlock_refuses_the_reader_a_file_and_without_it_the_file_opens,
        ),
        Trial::test(
            "the_filter_ends_the_reader_at_a_call_off_its_list_and_without_it_the_call_runs",
            the_filter_ends_the_reader_at_a_call_off_its_list_and_without_it_the_call_runs,
        ),
        Trial::test(
            "the_filter_lets_the_reader_map_no_memory_it_can_run_and_without_it_the_kernel_does",
            the_filter_lets_the_reader_map_no_memory_it_can_run_and_without_it_the_kernel_does,
        ),
        Trial::test(
            "the_reader_s_memory_is_bounded_and_without_the_limit_it_is_not",
            the_reader_s_memory_is_bounded_and_without_the_limit_it_is_not,
        ),
        Trial::test(
            "the_reader_s_descriptors_are_bounded_and_without_the_limit_they_are_not",
            the_reader_s_descriptors_are_bounded_and_without_the_limit_they_are_not,
        ),
        Trial::test(
            "a_write_into_a_file_ends_the_reader_and_without_the_limit_it_is_written",
            a_write_into_a_file_ends_the_reader_and_without_the_limit_it_is_written,
        ),
        Trial::test(
            "the_reader_ends_at_its_processor_time_and_without_the_limit_goes_on",
            the_reader_ends_at_its_processor_time_and_without_the_limit_goes_on,
        ),
        Trial::test(
            "a_silent_reader_is_ended_at_its_deadline_and_a_working_one_answers",
            a_silent_reader_is_ended_at_its_deadline_and_a_working_one_answers,
        ),
        Trial::test(
            "stop_ends_a_reader_that_works_on_and_without_it_the_work_goes_on",
            stop_ends_a_reader_that_works_on_and_without_it_the_work_goes_on,
        ),
        Trial::test(
            "a_reader_that_takes_no_request_is_ended_at_its_deadline_and_one_that_reads_takes_it",
            a_reader_that_takes_no_request_is_ended_at_its_deadline_and_one_that_reads_takes_it,
        ),
        Trial::test(
            "data_beyond_or_short_of_an_entry_s_size_is_refused_and_the_reader_s_own_is_taken",
            data_beyond_or_short_of_an_entry_s_size_is_refused_and_the_reader_s_own_is_taken,
        ),
        Trial::test(
            "a_listing_out_of_turn_or_cut_short_is_refused_and_the_reader_ended",
            a_listing_out_of_turn_or_cut_short_is_refused_and_the_reader_ended,
        ),
        Trial::test(
            "a_read_out_of_turn_is_refused_and_a_read_in_turn_taken",
            a_read_out_of_turn_is_refused_and_a_read_in_turn_taken,
        ),
        Trial::test(
            "a_read_in_turn_is_taken_and_an_encrypted_entry_not_asked_for",
            a_read_in_turn_is_taken_and_an_encrypted_entry_not_asked_for,
        ),
        Trial::test(
            "a_check_out_of_turn_is_refused_and_one_in_turn_passes",
            a_check_out_of_turn_is_refused_and_one_in_turn_passes,
        ),
        Trial::test(
            "a_stored_record_out_of_turn_or_unlike_its_listing_is_refused",
            a_stored_record_out_of_turn_or_unlike_its_listing_is_refused,
        ),
        Trial::test(
            "an_entry_that_cannot_be_copied_or_read_fails_its_rewrite",
            an_entry_that_cannot_be_copied_or_read_fails_its_rewrite,
        ),
        Trial::test(
            "a_reader_that_cannot_be_started_again_is_said",
            a_reader_that_cannot_be_started_again_is_said,
        ),
    ]
}

// ---------------------------------------------------------------------------
// The probe: the reader, in this binary.
// ---------------------------------------------------------------------------

/// The probe's work: `arguments` are the layers -- `reader` (the reader's
/// own), `traced` (its limits, and a list of every call), `short` (its
/// limits with a second of processor time), or some of `limits`,
/// `privileges`, `access` and `calls` (its list) -- and what to do:
/// `work` (the reader's, ended as its program ends it), `ready` (say so),
/// `open` (a file), `memory`
/// (take more than the reader's address space), `descriptors` (hold nine
/// more), `write` (into the file named next), `spin` (until that many
/// seconds of processor time are used), `silent` (answer nothing),
/// `endless` (answer progress for ever), or a mapping by its word
/// (`atomos_confinement::runnable::Asked`; `executable` maps its archive).
/// Never returns: it waits on its channel until it is ended, or, its work
/// ended, ends as the reader does.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    // Before any layer, as the reader takes them.
    let given = atomos_confinement::helper::given(&[]);
    let Ok(taken) = &given else {
        std::process::exit(90)
    };
    let length = atomos_archive_reader::length(&taken.input);
    let channel = taken.channel.as_fd();
    let said = match lay(argument(0)) {
        Err(error) => Some(format!("layer {}", atomos_error::said(&error))),
        Ok(()) => match argument(1) {
            // The reader's work and its end, as its program has them
            // (`src/main.rs`): why the work ended is said on standard
            // error, then its exit is a call off its list, at which its
            // filter ends it -- told to the test as the reader's end, at
            // once and with its cause, never waited out as one that hangs.
            "work" => {
                let failed = atomos_archive_reader::work(&taken.input, &taken.channel, length);
                atomos_confinement::layers::ended("the archive reader's work ended", &failed);
                std::process::exit(0);
            }
            "ready" => Some("ok".to_owned()),
            "open" => Some(match File::open("/etc/hostname") {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
            }),
            "memory" => {
                let mut taken: Vec<u8> = Vec::new();
                Some(match taken.try_reserve_exact(2 << 30) {
                    Ok(()) => "ok".to_owned(),
                    Err(_) => "refused".to_owned(),
                })
            }
            "descriptors" => {
                let copies: Result<Vec<OwnedFd>, _> = (0..9)
                    .map(|_| atomos_syscall::io::dup(&taken.input))
                    .collect();
                Some(match copies {
                    Ok(_) => "ok".to_owned(),
                    Err(error) => format!("refused {}", error.raw_os_error()),
                })
            }
            "write" => Some(match std::fs::write(argument(2), b"one byte too many") {
                Ok(()) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
            }),
            "spin" => {
                let seconds: u64 = argument(2).parse().unwrap_or(0);
                let mut turns = 0_u64;
                while processor_seconds() < seconds {
                    turns = std::hint::black_box(turns.wrapping_add(1));
                }
                Some("ok".to_owned())
            }
            "silent" => {
                let mut buffer = vec![0; MAXIMUM_MESSAGE];
                while matches!(heard(channel, &mut buffer, RecvFlags::empty()), Ok((_, came)) if came > 0)
                {
                }
                None
            }
            "endless" => {
                endless(channel);
                None
            }
            "deaf" => {
                deaf(channel);
                None
            }
            "overlong" => {
                lying(channel, LIED_SIZE * 2);
                None
            }
            "truncated" => {
                lying(channel, LIED_SIZE / 2);
                None
            }
            "scripted" => {
                scripted(&taken.input, channel);
                None
            }
            // What it says is what came of the mapping
            // (`atomos_confinement::runnable`): what the kernel made, or
            // why it refused it.
            word => Some(Asked::named(word).map_or_else(
                || format!("unknown action {word:?}"),
                |asked| asked.said(Some(taken.input.as_fd())),
            )),
        },
    };
    if let Some(said) = said {
        let _ = send(channel, said.as_bytes());
    }
    let mut byte = [0_u8; 1];
    while matches!(heard(channel, &mut byte, RecvFlags::empty()), Ok((_, came)) if came > 0) {}
    std::process::exit(0);
}

/// The endless reader's work on `channel`: once asked, its archive's
/// format answered, then progress for ever, until the channel refuses it.
fn endless(channel: BorrowedFd<'_>) {
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    if heard(channel, &mut buffer, RecvFlags::empty()).is_ok() {
        let format = Answer::Format(Format {
            container: Container::Tar,
            compression: Compression::None,
        });
        let _ = send(channel, &format.bytes());
        let mut bytes = 0_u64;
        loop {
            bytes = bytes.wrapping_add(1);
            let progress = Answer::Progress { bytes }.bytes();
            if send(channel, &progress).is_err() {
                break;
            }
        }
    }
}

/// A lying reader's work on `channel`: a listing of one file, `a`, of
/// [`LIED_SIZE`] bytes, and at each read `given` bytes of data for it.
fn lying(channel: BorrowedFd<'_>, given: usize) {
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    if heard(channel, &mut buffer, RecvFlags::empty()).is_err() {
        return;
    }
    let mut message = Vec::new();
    for answer in [
        Answer::Format(Format {
            container: Container::Tar,
            compression: Compression::None,
        }),
        Answer::Member(Member {
            position: 0,
            kind: MemberKind::File,
            name: Named::of(b"a"),
            link: Named::default(),
            size: u64::try_from(LIED_SIZE).ok(),
            packed: None,
            modified: None,
            mode: None,
            encrypted: false,
        }),
        Answer::Listed { count: 1 },
    ] {
        answer.write(&mut message);
    }
    if send(channel, &message).is_err() {
        return;
    }
    while let Ok((put, came)) = heard(channel, &mut buffer, RecvFlags::empty()) {
        if came == 0 {
            return;
        }
        if !matches!(Request::read(&buffer[..put]), Ok(Request::Read { .. })) {
            continue;
        }
        message.clear();
        for answer in [
            Answer::Begin { position: 0 },
            Answer::Data(&LIED[..given]),
            Answer::End { position: 0 },
            Answer::Done,
        ] {
            answer.write(&mut message);
        }
        if send(channel, &message).is_err() {
            return;
        }
    }
}

/// The scripted reader's work on `channel`: its archive, `script`, read
/// whole, is a turn after another ([`Turn`]): `A`, a count of messages and
/// each message, its length first, written once a request other than a
/// Choose came; `X`, an end at once; `U`, an end once a request waits,
/// unread. A confined reader may not exit: its filter ends it at the
/// exit's first call off its list, as an end it is.
fn scripted(script: &File, channel: BorrowedFd<'_>) {
    use std::os::unix::fs::FileExt as _;
    let mut bytes = Vec::new();
    let mut piece = vec![0; MAXIMUM_MESSAGE];
    while let Ok(read @ 1..) = script.read_at(&mut piece, u64::try_from(bytes.len()).unwrap_or(0)) {
        bytes.extend_from_slice(&piece[..read]);
    }
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    let mut rest = &bytes[..];
    let word = |rest: &mut &[u8]| {
        let (length, after) = rest.split_at(4);
        *rest = after;
        usize::try_from(u32::from_le_bytes(length.try_into().unwrap_or([0; 4]))).unwrap_or(0)
    };
    while let Some((&turn, after)) = rest.split_first() {
        rest = after;
        match turn {
            b'X' => std::process::exit(0),
            b'U' => {
                let _ = heard(channel, &mut buffer, RecvFlags::PEEK);
                std::process::exit(0)
            }
            _ => {}
        }
        loop {
            match heard(channel, &mut buffer, RecvFlags::empty()) {
                Ok((put, came)) if came > 0 => {
                    if !matches!(Request::read(&buffer[..put]), Ok(Request::Choose { .. })) {
                        break;
                    }
                }
                _ => return,
            }
        }
        for _ in 0..word(&mut rest) {
            let length = word(&mut rest);
            let (message, after) = rest.split_at(length);
            rest = after;
            if send(channel, message).is_err() {
                return;
            }
        }
    }
}

/// A turn of the scripted reader.
#[derive(Debug, Clone)]
enum Turn {
    /// These messages, once a request came.
    Answer(Vec<Vec<u8>>),
    /// An exit at once.
    Exit,
    /// An exit once a request waits, unread.
    Unread,
}

/// The script of `turns`, written at `path` as the scripted reader's
/// archive.
fn script(path: &Path, turns: &[Turn]) {
    let mut bytes = Vec::new();
    let length = |count: usize| u32::try_from(count).expect("a length").to_le_bytes();
    for turn in turns {
        match turn {
            Turn::Answer(messages) => {
                bytes.push(b'A');
                bytes.extend(length(messages.len()));
                for message in messages {
                    bytes.extend(length(message.len()));
                    bytes.extend(message);
                }
            }
            Turn::Exit => bytes.push(b'X'),
            Turn::Unread => bytes.push(b'U'),
        }
    }
    std::fs::write(path, bytes).expect("written");
}

/// One message of `answers`, back to back.
fn message(answers: &[Answer]) -> Vec<u8> {
    let mut message = Vec::new();
    for answer in answers {
        answer.write(&mut message);
    }
    message
}

/// A member of the scripted listings: a file of [`LIED_SIZE`] bytes at
/// `position`, stored as long as it is.
fn file_member(position: u64, name: &[u8], encrypted: bool) -> Member {
    Member {
        position,
        kind: MemberKind::File,
        name: Named::of(name),
        link: Named::default(),
        size: u64::try_from(LIED_SIZE).ok(),
        packed: u64::try_from(LIED_SIZE).ok(),
        modified: None,
        mode: None,
        encrypted,
    }
}

/// The listing of one file, `a`, of [`LIED_SIZE`] bytes in a `container`.
fn one_file_listed(container: Container, encrypted: bool) -> Turn {
    Turn::Answer(vec![message(&[
        Answer::Format(Format {
            container,
            compression: Compression::None,
        }),
        Answer::Member(file_member(0, b"a", encrypted)),
        Answer::Listed { count: 1 },
    ])])
}

/// The archive scripted by `turns` at `path`, opened by the scripted
/// reader.
fn scripted_open(path: &Path, turns: &[Turn]) -> Result<reading::Archive, Error> {
    script(path, turns);
    reading::open(
        &Reader::at(linked(SCRIPTED)),
        path,
        &Limits::default(),
        &Control::new(),
    )
}

/// Whether `result` failed with `said` among what its error says.
fn refused_as<T: std::fmt::Debug>(result: &Result<T, Error>, said: &str) -> Result<(), Failed> {
    match result {
        Err(error) if common::said(error).contains(said) => Ok(()),
        other => Err(format!("not refused as {said:?}: {other:?}").into()),
    }
}

fn a_listing_out_of_turn_or_cut_short_is_refused_and_the_reader_ended() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("script");
    let tar = Answer::Format(Format {
        container: Container::Tar,
        compression: Compression::None,
    });
    for (turns, said) in [
        (
            vec![Turn::Answer(vec![message(&[Answer::Listed { count: 0 }])])],
            "no format first",
        ),
        (
            vec![Turn::Answer(vec![message(&[
                tar.clone(),
                Answer::Member(file_member(2, b"a", false)),
                Answer::Member(file_member(1, b"b", false)),
            ])])],
            "a place not after the one before",
        ),
        (
            vec![Turn::Answer(vec![message(&[
                tar.clone(),
                Answer::Member(file_member(3, b"a", false)),
                Answer::Listed { count: 2 },
            ])])],
            "a count below the places listed",
        ),
        (
            vec![Turn::Answer(vec![message(&[
                tar.clone(),
                Answer::Begin { position: 0 },
            ])])],
            "no member, progress or end of a listing",
        ),
        (
            vec![Turn::Answer(vec![message(&[
                tar.clone(),
                Answer::Listed { count: 0 },
                Answer::Progress { bytes: 1 },
            ])])],
            "answers after the end",
        ),
        // A message longer than any the protocol has.
        (
            vec![Turn::Answer(vec![vec![0; MAXIMUM_MESSAGE + 1]])],
            "a message of 65537 bytes",
        ),
        // A reader that ends before it answers, and one that ends with the
        // request unread.
        (vec![Turn::Exit], "ended before it answered"),
        (vec![Turn::Unread], "ended before it answered"),
    ] {
        refused_as(&scripted_open(&path, &turns), said)?;
    }
    // The control: progress before the format -- a reader that decodes
    // little from much as it identifies -- is taken.
    let listed = scripted_open(
        &path,
        &[Turn::Answer(vec![message(&[
            Answer::Progress { bytes: 1 << 20 },
            tar.clone(),
            Answer::Member(file_member(0, b"a", false)),
            Answer::Listed { count: 1 },
        ])])],
    )
    .map_err(|error| common::said(&error))?;
    if listed.listing.files().len() != 1 {
        return Err(format!("progress before the format: {listed:?}").into());
    }
    // What is no regular file is no archive, and a reader that is not there
    // is said as the reader's failure.
    if !matches!(
        reading::open(
            &common::reader(),
            directory.path(),
            &Limits::default(),
            &Control::new()
        ),
        Err(Error::Unsupported)
    ) {
        return Err("a folder opened as an archive".into());
    }
    script(&path, &[]);
    if !matches!(
        reading::open(
            &Reader::at(directory.path().join("no-reader")),
            &path,
            &Limits::default(),
            &Control::new()
        ),
        Err(Error::Reader {
            source: Failure::Start { .. },
            ..
        })
    ) {
        return Err("a reader that is not there started".into());
    }
    Ok(())
}

fn a_read_out_of_turn_is_refused_and_a_read_in_turn_taken() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("script");
    let chosen: BTreeMap<usize, &str> = [(0, "a")].into_iter().collect();
    let data = || Answer::Data(&LIED[..LIED_SIZE]);
    let read =
        |answers: &[Answer],
         visitor: &mut dyn FnMut(&mut reading::Data<'_>) -> Result<(), Error>| {
            let archive = scripted_open(
                &path,
                &[
                    one_file_listed(Container::Tar, false),
                    Turn::Answer(vec![message(answers)]),
                ],
            )?;
            reading::visit(&archive, &chosen, &Control::new(), &mut |_, _, data| {
                visitor(data)
            })
        };
    let mut whole = |data: &mut reading::Data<'_>| {
        let mut taken = Vec::new();
        // A read into no room takes nothing, and asks the reader nothing.
        let room: &mut [u8] = &mut [];
        if data.read(room).map_err(|source| Error::Damaged {
            path: "a".into(),
            source,
        })? != 0
        {
            return Err(Error::Unsupported);
        }
        data.read_to_end(&mut taken)
            .map(drop)
            .map_err(|source| Error::Damaged {
                path: "a".into(),
                source,
            })
    };
    for (answers, said) in [
        (vec![Answer::Done], "no beginning of a chosen entry"),
        (
            vec![
                Answer::Begin { position: 0 },
                data(),
                Answer::End { position: 0 },
                Answer::Done,
                Answer::Progress { bytes: 1 },
            ],
            "answers after the end",
        ),
        (
            vec![
                Answer::Begin { position: 0 },
                data(),
                Answer::End { position: 0 },
                Answer::Begin { position: 0 },
            ],
            "no end of a read",
        ),
        (
            vec![Answer::Begin { position: 0 }, Answer::Listed { count: 1 }],
            "no data or end of an entry",
        ),
        (
            vec![Answer::Failed(protocol::Failure::Changed)],
            "no longer holds the entry it was listed with",
        ),
        (
            vec![Answer::Failed(protocol::Failure::Encrypted)],
            "an encrypted entry it was not asked for",
        ),
        (
            vec![Answer::Failed(protocol::Failure::Request)],
            "a request refused",
        ),
    ] {
        refused_as(&read(&answers, &mut whole), said)?;
    }
    // A visitor that reads on after a failure is refused again, and one
    // that takes no data has the rest drained, out of turn as well.
    let out_of_turn = [Answer::Begin { position: 0 }, Answer::Listed { count: 1 }];
    let mut refused_again = false;
    let mut again = |data: &mut reading::Data<'_>| {
        let mut byte = [0_u8; 1];
        let first = data.read(&mut byte);
        let second = data.read(&mut byte);
        refused_again = first.is_err() && second.is_err();
        Ok(())
    };
    refused_as(
        &read(&out_of_turn, &mut again),
        "no data or end of an entry",
    )?;
    if !refused_again {
        return Err("a read after a failure was not refused".into());
    }
    refused_as(
        &read(&out_of_turn, &mut |_| Ok(())),
        "no data or end of an entry",
    )?;
    Ok(())
}

fn a_read_in_turn_is_taken_and_an_encrypted_entry_not_asked_for() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("script");
    let chosen: BTreeMap<usize, &str> = [(0, "a")].into_iter().collect();
    // The control: a read in turn, with progress before its end, is
    // taken -- and an open archive says how it is read.
    let archive = scripted_open(
        &path,
        &[
            one_file_listed(Container::Tar, false),
            Turn::Answer(vec![message(&[
                Answer::Begin { position: 0 },
                Answer::Data(&LIED[..LIED_SIZE]),
                Answer::End { position: 0 },
                Answer::Progress { bytes: 1 },
                Answer::Done,
            ])]),
        ],
    )
    .map_err(|error| common::said(&error))?;
    let mut taken = Vec::new();
    reading::visit(&archive, &chosen, &Control::new(), &mut |_, _, data| {
        data.read_to_end(&mut taken)
            .map(drop)
            .map_err(|source| Error::Damaged {
                path: "a".into(),
                source,
            })
    })
    .map_err(|error| common::said(&error))?;
    if taken != vec![b'x'; LIED_SIZE] {
        return Err(format!("the data read in turn: {taken:?}").into());
    }
    let shown = format!("{archive:?}");
    if !shown.contains("Session") || !shown.contains("helper") {
        return Err(format!("the open archive shown: {shown}").into());
    }
    // An encrypted entry chosen is refused before the reader is asked.
    let encrypted = scripted_open(&path, &[one_file_listed(Container::Zip, true)])
        .map_err(|error| common::said(&error))?;
    let visited = reading::visit(&encrypted, &chosen, &Control::new(), &mut |_, _, _| Ok(()));
    if !matches!(visited, Err(Error::Encrypted { .. })) {
        return Err(format!("an encrypted entry visited: {visited:?}").into());
    }
    Ok(())
}

fn a_check_out_of_turn_is_refused_and_one_in_turn_passes() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("script");
    let checked = |answers: &[Answer]| {
        let archive = scripted_open(
            &path,
            &[
                one_file_listed(Container::Tar, false),
                Turn::Answer(vec![message(answers)]),
            ],
        )?;
        reading::test(&archive, &Control::new())
    };
    refused_as(
        &checked(&[Answer::Begin { position: 0 }, Answer::Begin { position: 0 }]),
        "no end of a checked entry",
    )?;
    // The controls: progress within the entry is taken, and an archive of
    // no entry passes without a read.
    checked(&[
        Answer::Begin { position: 0 },
        Answer::Progress { bytes: 1 },
        Answer::End { position: 0 },
        Answer::Done,
    ])
    .map_err(|error| common::said(&error))?;
    let empty = scripted_open(
        &path,
        &[Turn::Answer(vec![message(&[
            Answer::Format(Format {
                container: Container::Tar,
                compression: Compression::None,
            }),
            Answer::Listed { count: 0 },
        ])])],
    )
    .map_err(|error| common::said(&error))?;
    reading::test(&empty, &Control::new()).map_err(|error| common::said(&error))?;
    // An archive with an encrypted entry is not checked.
    let encrypted = scripted_open(&path, &[one_file_listed(Container::Zip, true)])
        .map_err(|error| common::said(&error))?;
    let tested = reading::test(&encrypted, &Control::new());
    if !matches!(tested, Err(Error::Encrypted { .. })) {
        return Err(format!("an encrypted archive checked: {tested:?}").into());
    }
    Ok(())
}

fn a_stored_record_out_of_turn_or_unlike_its_listing_is_refused() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("script.zip");
    let two_files = Turn::Answer(vec![message(&[
        Answer::Format(Format {
            container: Container::Zip,
            compression: Compression::None,
        }),
        Answer::Member(file_member(0, b"a", false)),
        Answer::Member(file_member(1, b"b", false)),
        Answer::Listed { count: 2 },
    ])]);
    let stored = u64::try_from(LIED_SIZE).unwrap_or(0);
    let record = |edit: &dyn Fn(&mut Stored)| {
        let mut record = Record {
            position: 0,
            stored: Stored {
                kind: ZipKind::File,
                method: Method::Stored,
                encryption: None,
                system: System::Unix,
                attributes: 0,
                flags: 0,
                dos: (0, 0),
                mtime: None,
                crc32: 0,
                size: stored,
                compressed: stored,
                at: 0,
            },
        };
        edit(&mut record.stored);
        record
    };
    let deleted = |answers: &[Answer]| {
        let archive = scripted_open(
            &path,
            &[two_files.clone(), Turn::Answer(vec![message(answers)])],
        )?;
        writing::delete(&archive, &[1], Level::default(), &Utc, &Control::new())
    };
    refused_as(
        &deleted(&[Answer::Progress { bytes: 1 }, Answer::Done]),
        "no record of a stored entry",
    )?;
    // A record unlike its listing in each of what is held to it: its
    // size, its stored size, its kind, its encryption, and its stored
    // bytes beyond the archive's end.
    for unlike in [
        record(&|record| record.size = stored + 1),
        record(&|record| record.compressed = stored + 1),
        record(&|record| record.kind = ZipKind::Directory),
        record(&|record| record.encryption = Some(Encryption::Strong)),
        record(&|record| record.at = 1 << 40),
    ] {
        refused_as(
            &deleted(&[Answer::Stored(unlike)]),
            "a record unlike its entry's listing",
        )?;
    }
    // The control: every entry deleted asks the reader for no record.
    let archive = scripted_open(&path, &[two_files]).map_err(|error| common::said(&error))?;
    writing::delete(&archive, &[0, 1], Level::default(), &Utc, &Control::new())
        .map_err(|error| common::said(&error))?;
    Ok(())
}

fn an_entry_that_cannot_be_copied_or_read_fails_its_rewrite() -> Result<(), Failed> {
    let directory = common::scratch();
    let listed = |container, encrypted| {
        Turn::Answer(vec![message(&[
            Answer::Format(Format {
                container,
                compression: Compression::None,
            }),
            Answer::Member(file_member(0, b"a", encrypted)),
            Answer::Member(file_member(1, b"b", false)),
            Answer::Listed { count: 2 },
        ])])
    };
    let deleted = |name: &str, turns: &[Turn]| {
        let archive = scripted_open(&directory.path().join(name), turns)?;
        writing::delete(&archive, &[1], Level::default(), &Utc, &Control::new())
    };
    // A ZIP entry kept whose encryption a copy cannot carry.
    let strong = Record {
        position: 0,
        stored: Stored {
            kind: ZipKind::File,
            method: Method::Stored,
            encryption: Some(Encryption::Strong),
            system: System::Unix,
            attributes: 0,
            flags: 0,
            dos: (0, 0),
            mtime: None,
            crc32: 0,
            size: u64::try_from(LIED_SIZE).unwrap_or(0),
            compressed: u64::try_from(LIED_SIZE).unwrap_or(0),
            at: 0,
        },
    };
    refused_as(
        &deleted(
            "strong.zip",
            &[
                listed(Container::Zip, true),
                Turn::Answer(vec![message(&[Answer::Stored(strong), Answer::Done])]),
            ],
        ),
        "strong encryption",
    )?;
    // A tar entry kept whose data the reader finds damaged as it reads.
    refused_as(
        &deleted(
            "damaged.tar",
            &[
                listed(Container::Tar, false),
                Turn::Answer(vec![message(&[
                    Answer::Begin { position: 0 },
                    Answer::Failed(protocol::Failure::Damaged {
                        detail: "cut short".to_owned(),
                    }),
                ])]),
            ],
        ),
        // The reader's own words withheld: they may name an entry
        // (CONTRIBUTING §12d).
        "the archive reader found it damaged, in words withheld as they may name an entry",
    )
}

fn a_reader_that_cannot_be_started_again_is_said() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("script");
    // The scripted reader under its own name, in a folder of the test's.
    let folder = directory.path().join("gone");
    std::fs::create_dir(&folder).map_err(|error| common::said(&error))?;
    let program = folder.join(SCRIPTED);
    atomos_testkit::links::hard(linked(SCRIPTED), &program)
        .map_err(|error| common::said(&error))?;
    script(&path, &[one_file_listed(Container::Tar, false), Turn::Exit]);
    let archive = reading::open(
        &Reader::at(&program),
        &path,
        &Limits::default(),
        &Control::new(),
    )
    .map_err(|error| common::said(&error))?;
    let chosen: BTreeMap<usize, &str> = [(0, "a")].into_iter().collect();
    // The reader ends at the read; the next read starts one again, which
    // is no longer there.
    refused_as(
        &reading::visit(&archive, &chosen, &Control::new(), &mut |_, _, _| Ok(())),
        "ended before it answered",
    )?;
    std::fs::remove_file(&program).map_err(|error| common::said(&error))?;
    match reading::visit(&archive, &chosen, &Control::new(), &mut |_, _, _| Ok(())) {
        Err(Error::Reader {
            source: Failure::Start { .. },
            ..
        }) => Ok(()),
        other => Err(format!("a reader gone, started again: {other:?}").into()),
    }
}

/// `recv(2)` as a helper's list has it: `recvmsg(2)`, since the channel
/// takes its records so (`atomos_confinement::channel`); what was put into
/// `buffer` and how long the record was.
fn heard(
    channel: impl std::os::fd::AsFd,
    buffer: &mut [u8],
    flags: RecvFlags,
) -> Result<(usize, usize), atomos_syscall_process::Errno> {
    recvmsg(channel, buffer, flags).map(|received| (received.length, received.full_length))
}

/// The deaf reader's work on `channel`: the first request answered with a
/// listing of [`DEAF_ENTRIES`] files, gathered into messages as the reader
/// gathers them, then progress written for ever and nothing read.
fn deaf(channel: BorrowedFd<'_>) {
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    if heard(channel, &mut buffer, RecvFlags::empty()).is_err() {
        return;
    }
    let format = Answer::Format(Format {
        container: Container::Tar,
        compression: Compression::None,
    });
    let members = (0..DEAF_ENTRIES).map(|position| {
        Answer::Member(Member {
            position,
            kind: MemberKind::File,
            name: Named::of(format!("file-{position}").as_bytes()),
            link: Named::default(),
            size: Some(0),
            packed: None,
            modified: None,
            mode: None,
            encrypted: false,
        })
    });
    let mut message = Vec::new();
    for answer in std::iter::once(format)
        .chain(members)
        .chain(std::iter::once(Answer::Listed {
            count: DEAF_ENTRIES,
        }))
    {
        let bytes = answer.bytes();
        if message.len() + bytes.len() > MAXIMUM_MESSAGE {
            if send(channel, &message).is_err() {
                return;
            }
            message.clear();
        }
        message.extend_from_slice(&bytes);
    }
    let progress = Answer::Progress { bytes: 1 }.bytes();
    let mut sent = send(channel, &message);
    while sent.is_ok() {
        sent = send(channel, &progress);
    }
}

/// The layers named, laid in their order.
fn lay(layers: &str) -> Result<(), layers::Error> {
    match layers {
        "reader" => {
            atomos_archive_reader::confine();
            Ok(())
        }
        "traced" => {
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &AllowList::traced_run(),
                beneath: &[],
            });
            Ok(())
        }
        "short" => limit_resources(&layers::Limits {
            processor_seconds: 1,
            ..LIMITS
        }),
        some => {
            let named: Vec<&str> = some.split(',').collect();
            if named.contains(&"limits") {
                limit_resources(&LIMITS)?;
            }
            if named.contains(&"privileges") {
                forbid_privileges()?;
            }
            if named.contains(&"access") {
                restrict_access(&[])?;
            }
            if named.contains(&"calls") {
                restrict_system_calls(&system_calls())?;
            }
            Ok(())
        }
    }
}

/// The processor time the probe has used, in whole seconds: its user and
/// system time from `/proc/self/stat`, in the kernel's ticks of a hundredth
/// of a second.
fn processor_seconds() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit_once(") ").map_or("", |(_, after)| after);
    let ticks: u64 = after
        .split(' ')
        .skip(11)
        .take(2)
        .filter_map(|field| field.parse::<u64>().ok())
        .sum();
    ticks / 100
}

// ---------------------------------------------------------------------------
// The test's side.
// ---------------------------------------------------------------------------

/// The probe's environment: nothing of the test's but where a measurement
/// of coverage counts it (LLVM's continuous mode, decision 0139).
fn environment() -> Vec<OsString> {
    std::env::var_os("LLVM_PROFILE_FILE")
        .map(|file| {
            let mut variable = OsString::from("LLVM_PROFILE_FILE=");
            variable.push(file);
            variable
        })
        .into_iter()
        .collect()
}

/// This binary, as the probe's program.
fn this_binary() -> PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's binary: {}", atomos_error::said(&error)))
}

/// This binary linked under `name`, in a folder of this run's own under the
/// target directory: a reader the engine starts by its path, which is this
/// binary acting as `name` says. A hard link, never a copy: a copy written
/// by this process could be held open for writing by a fork on another
/// thread when it is started (§5d rule 36).
fn linked(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("reader-{}", std::process::id()))
        .join(name);
    if !path.exists() {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).expect("a folder");
        }
        // Another test may link it meanwhile.
        match atomos_testkit::links::hard(this_binary(), &path) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                panic!("linked: {}", common::said(&error))
            }
            _ => {}
        }
    }
    path
}

/// A channel: the test's end and the probe's, `SOCK_SEQPACKET` as the
/// reader's.
fn channel() -> (OwnedFd, OwnedFd) {
    socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel")
}

/// The probe's program: `arguments` after its first, its channel
/// `theirs` as descriptor 1, the test's standard error as 2, and the
/// archive -- or, for an action that needs none, `/dev/null` -- as 0.
fn started<T>(
    arguments: &[&str],
    theirs: &OwnedFd,
    archive: &File,
    then: impl FnOnce(&Program<'_>) -> T,
) -> T {
    started_saying(arguments, theirs, archive, None, then)
}

/// The probe's program as [`started`] makes it, its standard error `said`
/// where there is one, the test's own where not.
#[expect(
    clippy::disallowed_methods,
    reason = "the test's own standard error, handed to the probe as its descriptor 2, where a reader that could not confine itself says why: a channel handed to a child (CONTRIBUTING.md §6b)"
)]
fn started_saying<T>(
    arguments: &[&str],
    theirs: &OwnedFd,
    archive: &File,
    said: Option<BorrowedFd<'_>>,
    then: impl FnOnce(&Program<'_>) -> T,
) -> T {
    let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
    all.extend(arguments.iter().map(OsStr::new));
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let standard_error = std::io::stderr();
    let said = said.unwrap_or_else(|| standard_error.as_fd());
    let descriptors: Vec<(BorrowedFd<'_>, RawFd)> =
        vec![(archive.as_fd(), 0), (theirs.as_fd(), 1), (said, 2)];
    let binary = this_binary();
    then(&Program {
        path: &binary,
        arguments: &all,
        descriptors: &descriptors,
        environment: &environment,
    })
}

/// A file to hand a probe that reads none.
fn nothing() -> File {
    File::open("/dev/null").expect("/dev/null")
}

/// A probe started with `arguments`, its channel the test's.
struct Probe {
    helper: Helper,
    channel: OwnedFd,
}

impl Probe {
    fn start(arguments: &[&str]) -> Self {
        Self::start_on(arguments, &nothing())
    }

    /// The same, `archive` its descriptor 0.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
    )]
    fn start_on(arguments: &[&str], archive: &File) -> Self {
        let (channel, theirs) = channel();
        let helper = started(arguments, &theirs, archive, Helper::start)
            .unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
        Self { helper, channel }
    }

    /// What it said, within the strictest timeout: `None` where it ended
    /// without a word.
    fn said(&mut self) -> Option<String> {
        let message = received(&self.channel, Timeout::Answer.duration());
        message.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    /// How it ended: by itself within the strictest timeout, or by the
    /// test's `SIGKILL`.
    fn ended(mut self) -> ChildStatus {
        match self.helper.wait_within(Timeout::Answer.duration()) {
            Ok(Some(status)) => status,
            Ok(None) => self.helper.end().expect("ended"),
            Err(error) => panic!("the probe: {}", atomos_error::said(&error)),
        }
    }
}

/// The next message on `channel`, within `within`: `None` where it closed.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn received(channel: &OwnedFd, within: Duration) -> Option<Vec<u8>> {
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::time::Timespec;
    let timeout = Timespec {
        tv_sec: i64::try_from(within.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: 0,
    };
    let ready = poll(&mut [PollFd::new(channel, PollFlags::IN)], Some(&timeout)).expect("a wait");
    assert!(ready > 0, "nothing within {within:?}");
    let mut buffer = vec![0; MAXIMUM_MESSAGE];
    match recv(channel, &mut buffer, RecvFlags::empty()) {
        Ok((0, _)) | Err(_) => None,
        Ok((put, _)) => Some(buffer[..put].to_vec()),
    }
}

/// The probe run with `arguments` to its end: what it said, and how it
/// ended -- ended by the test once it said it, unless it ended first.
fn run(arguments: &[&str]) -> (Option<String>, ChildStatus) {
    run_on(arguments, &nothing())
}

/// The probe run with `arguments` to its end, `archive` its descriptor 0:
/// what it said, and how it ended.
fn run_on(arguments: &[&str], archive: &File) -> (Option<String>, ChildStatus) {
    let mut probe = Probe::start_on(arguments, archive);
    let said = probe.said();
    probe.helper.end().expect("ended");
    (said, probe.ended())
}

/// One request sent to a reader on `channel`.
fn ask(channel: &OwnedFd, request: &Request) {
    sendmsg(channel, &request.bytes(), &[], SendFlags::NOSIGNAL).expect("the request sent");
}

/// The answers on `channel` until one that ends a request -- a listing's
/// end, a read's, a failure -- or the channel closes.
fn answers(channel: &OwnedFd) -> common::Taken {
    common::Taken::until(
        || received(channel, Timeout::Answer.duration()),
        |answer| {
            matches!(
                answer,
                Answer::Listed { .. } | Answer::Done | Answer::Failed(_)
            )
        },
    )
}

/// The reference work on one archive, as the engine asks it: listed, then
/// every entry listed read decoded, then checked, and for a ZIP archive as
/// it is stored; how each request was answered last: its failure, or
/// none.
fn engine_work(channel: &OwnedFd, named: Option<Format>) -> Vec<Result<(), protocol::Failure>> {
    let mut last = Vec::new();
    ask(
        channel,
        &Request::List {
            entries: 1_000_000,
            named,
        },
    );
    let taken = answers(channel);
    let listing = taken.answers();
    let format = listing.iter().find_map(|answer| match answer {
        Answer::Format(format) => Some(*format),
        _ => None,
    });
    let positions: Vec<u64> = listing
        .iter()
        .filter_map(|answer| match answer {
            Answer::Member(member) => Some(member.position),
            _ => None,
        })
        .collect();
    last.extend(listing.last().map(ending));
    let Some(format) = format else {
        return last;
    };
    let mut modes = vec![Mode::Decoded, Mode::Checked];
    if format.container == Container::Zip {
        modes.push(Mode::Stored);
    }
    for mode in modes {
        if positions.is_empty() {
            break;
        }
        ask(
            channel,
            &Request::Choose {
                positions: positions.clone(),
            },
        );
        ask(channel, &Request::Read { mode, format });
        last.extend(answers(channel).answers().last().map(ending));
    }
    last
}

/// How a request was answered last: its failure, or none.
fn ending(answer: &Answer<'_>) -> Result<(), protocol::Failure> {
    match answer {
        Answer::Failed(failure) => Err(failure.clone()),
        _ => Ok(()),
    }
}

/// The reference work: an archive of every format the reader reads, two
/// of many entries, a damaged one and one of no format, each with whether
/// its work ends well.
fn reference(directory: &Path) -> Vec<(String, PathBuf, bool)> {
    let tree = directory.join("tree");
    common::lay_out(
        &tree,
        &[
            ("docs/", ""),
            (
                "docs/a.txt",
                "the first file's words, more than once, more than once",
            ),
            ("docs/b.bin", "\u{1}\u{2}\u{3}"),
            ("link", "-> docs/a.txt"),
        ],
    );
    let tops = vec![tree.join("docs"), tree.join("link")];
    let mut made = Vec::new();
    for found in atomos_archive_manager_model::format::TYPES
        .iter()
        .filter(|found| found.creatable)
    {
        let extension = found.extensions[0];
        let path = directory.join(format!("archive{extension}"));
        let sources = if found.format.container == Container::Single {
            vec![tree.join("docs/a.txt")]
        } else {
            tops.clone()
        };
        common::created(&path, found.format, &sources);
        made.push((extension.to_owned(), path, true));
    }
    // A directory of many entries, whose list outgrows glibc's mapping
    // threshold and so grows by remapping, as a large archive's does.
    let many = directory.join("many");
    std::fs::create_dir(&many).expect("made");
    for each in 0..2048 {
        std::fs::write(many.join(format!("file {each:04}")), "").expect("written");
    }
    for extension in [".zip", ".tar"] {
        let path = directory.join(format!("many{extension}"));
        let found = named(&path).expect("a format");
        common::created(&path, found, std::slice::from_ref(&many));
        made.push((format!("many entries in a {extension}"), path, true));
    }
    // 7z, which atomos reads and does not write: 7-Zip's archives among
    // the read crate's fixtures, each family of coders -- LZMA's under the
    // branch converters, BCJ2's four streams, PPMd, Deflate, bzip2 -- and
    // two encrypted: one whose entries are listed and refused when read,
    // one whose names are, refused when listed.
    let made_by_7_zip =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-archive-read/data/7z");
    for (name, good) in [
        ("lzma2.7z", true),
        ("lzma.7z", true),
        ("bcj2.7z", true),
        ("delta.7z", true),
        ("ppmd.7z", true),
        ("deflate.7z", true),
        ("bzip2.7z", true),
        ("encrypted.7z", false),
        ("hidden.7z", false),
    ] {
        let path = directory.join(name);
        std::fs::copy(made_by_7_zip.join(name), &path).expect("copied");
        made.push((format!("7-Zip's {name}"), path, good));
    }
    let damaged = directory.join("damaged.tar.gz");
    let whole = std::fs::read(directory.join("archive.tar.gz")).expect("read");
    std::fs::write(&damaged, &whole[..whole.len() / 2]).expect("written");
    made.push(("a damaged .tar.gz".to_owned(), damaged, false));
    let unsupported = directory.join("notes.txt");
    std::fs::write(&unsupported, "no archive").expect("written");
    made.push(("no archive".to_owned(), unsupported, false));
    made
}

/// The format the name of `path` says, as the engine tells the reader.
fn named(path: &Path) -> Option<Format> {
    path.file_name()
        .and_then(OsStr::to_str)
        .and_then(atomos_archive_manager_model::format::by_name)
        .map(|(found, _)| found.format)
}

/// Whether the last answers of a work end well: no failure.
fn well(last: &[Result<(), protocol::Failure>]) -> bool {
    !last.is_empty() && last.iter().all(Result::is_ok)
}

fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let directory = common::scratch();
    let mut made = BTreeSet::new();
    for (what, path, good) in reference(directory.path()) {
        let archive = File::open(&path).expect("the archive opened");
        let (ours, theirs) = channel();
        let mut traced = started(&["traced", "work"], &theirs, &archive, trace::traced)
            .map_err(|error| atomos_error::said(&error))?;
        drop(theirs);
        let last = engine_work(&ours, named(&path));
        if well(&last) != good {
            return Err(format!("{what}: answered {last:?}").into());
        }
        let _ = traced.helper().end();
        let trace = traced
            .finish(Timeout::Answer.duration())
            .map_err(|error| atomos_error::said(&error))?;
        let after = trace
            .after_confinement()
            .map_err(|error| atomos_error::said(&error))?;
        if after.is_empty() || trace.numbers().len() <= after.len() {
            return Err(format!("no confinement in the trace: {:?}", trace.numbers()).into());
        }
        made.extend(after);
    }
    let made: Vec<SystemCall> = made.into_iter().collect();
    // The list compiled into the reader, whose margin the list made again
    // from the trace keeps.
    let list = AllowList::read(atomos_archive_reader::SYSTEM_CALLS)
        .map_err(|error| atomos_error::said(&error))?;
    // The list file held to the trace: the list it makes, written as a list
    // is, and where it is not, why (`AllowList::unlike`).
    atomos_testkit::golden::held_by(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE),
        list.regenerated(&made).to_string(),
        |golden| {
            AllowList::unlike(&String::from_utf8_lossy(golden), &made)
                .unwrap_or_else(|error| Some(atomos_error::said(&error)))
                .map(Judged::Differs)
        },
    );
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn the_reference_work_runs_under_the_reader_s_own_list() -> Result<(), Failed> {
    let directory = common::scratch();
    for (what, path, good) in reference(directory.path()) {
        let archive = File::open(&path).expect("the archive opened");
        let (ours, theirs) = channel();
        let mut helper = started(&["reader", "work"], &theirs, &archive, Helper::start)
            .map_err(|error| atomos_error::said(&error))?;
        drop(theirs);
        let last = engine_work(&ours, named(&path));
        // Still at work, waiting for the next request: ended by the test.
        let ended = helper.end().map_err(|error| atomos_error::said(&error))?;
        if well(&last) != good || ended != ChildStatus::Killed(Signal::KILL) {
            return Err(format!("{what} under the reader's list: {last:?}, {ended:?}").into());
        }
    }
    Ok(())
}

fn landlock_refuses_the_reader_a_file_and_without_it_the_file_opens() -> Result<(), Failed> {
    let (said, _) = run(&["privileges,access", "open"]);
    if said.as_deref() != Some("refused 13") {
        return Err(format!("a file opened under Landlock: {said:?}").into());
    }
    let (said, _) = run(&["limits,privileges", "open"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("a file opened without Landlock: {said:?}").into());
    }
    Ok(())
}

/// How soon a reader whose work ended is ended by its filter: a tenth of
/// the strictest timeout -- its end takes a line and a call, and a probe
/// that waits on reaches the whole timeout.
fn at_once() -> Duration {
    Timeout::Answer.duration() / 10
}

/// The probe's work ends as the reader's program ends it: its answer
/// cannot be sent -- the test's end of the channel is shut for reading
/// before the request goes, so the send is refused (`EPIPE`) whenever it
/// comes -- so its work ends, it says why on its standard error, and its
/// filter ends it at its exit. Asserted: ended by `SIGSYS` within
/// [`at_once`], and the exact line of its cause. A probe that waited on
/// after its work ended was told as one that hangs, the strictest timeout
/// later and without a cause (picturehang, 2026-12-24).
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn the_probe_ends_its_work_as_the_reader_s_program_does() -> Result<(), Failed> {
    let (mut said, standard_error) = std::io::pipe().expect("a pipe");
    let (ours, theirs) = channel();
    let mut helper = started_saying(
        &["reader", "work"],
        &theirs,
        &nothing(),
        Some(standard_error.as_fd()),
        Helper::start,
    )
    .map_err(|error| atomos_error::said(&error))?;
    drop(standard_error);
    drop(theirs);
    shutdown_reading(&ours).map_err(|error| atomos_error::said(&error))?;
    ask(
        &ours,
        &Request::List {
            entries: 1,
            named: None,
        },
    );
    let ended = helper.wait_within(at_once());
    if !matches!(ended, Ok(Some(ChildStatus::Killed(Signal::SYS)))) {
        let _ = helper.end();
        return Err(format!(
            "a probe whose answer could not be sent, within {:?}: {ended:?}",
            at_once()
        )
        .into());
    }
    drop(helper);
    let mut line = String::new();
    std::io::Read::read_to_string(&mut said, &mut line).expect("its standard error");
    let expected = format!(
        "<3>[helper-work-ended] the archive reader's work ended: {}\n",
        std::io::Error::from(Errno::PIPE)
    );
    if line == expected {
        Ok(())
    } else {
        Err(
            format!("a probe whose answer could not be sent said {line:?}, not {expected:?}")
                .into(),
        )
    }
}

fn the_filter_ends_the_reader_at_a_call_off_its_list_and_without_it_the_call_runs()
-> Result<(), Failed> {
    for layers in ["privileges,calls", "reader"] {
        let (said, ended) = run(&[layers, "open"]);
        if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
            return Err(format!("a file opened under {layers}: {said:?}, {ended:?}").into());
        }
        // The control of the end: under the same layers the probe reaches
        // its action and speaks, so that the end above is the call's.
        let (said, ended) = run(&[layers, "ready"]);
        if said.as_deref() != Some("ok") || ended != ChildStatus::Killed(Signal::KILL) {
            return Err(format!("the probe ready under {layers}: {said:?}, {ended:?}").into());
        }
    }
    // The control: without the filter the call is made -- and Landlock
    // refuses it, which is no end.
    let (said, ended) = run(&["limits,privileges,access", "open"]);
    if said.as_deref() != Some("refused 13") || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("a file opened without the filter: {said:?}, {ended:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-PERM-293. Technique: fault-injection. Oracle: mmap(2),
/// seccomp(2) -- the filter's `SIGSYS`.
///
/// The reader taken over by its archive maps no new memory it can run: under
/// its own layers new memory mapped to be read and written runs -- its
/// allocator's way, as its work maps --, while its archive mapped to be
/// run ends it by `SIGSYS`. The archive is a program's bytes -- this
/// test's own, on a file system programs run from, so that no `noexec`
/// mount refuses it first. The control: every layer but the filter, where
/// the kernel lets it. Memory made runnable after it was mapped is
/// refused by the filter too, but asked of no kernel until the owner
/// grants `mprotect(2)` its place (mpr-1).
fn the_filter_lets_the_reader_map_no_memory_it_can_run_and_without_it_the_kernel_does()
-> Result<(), Failed> {
    let program = File::open(this_binary())
        .map_err(|error| format!("this test's program: {}", atomos_error::said(&error)))?;
    atomos_testkit::runnable::refused("reader", "limits,privileges,access", |layers, word| {
        run_on(&[layers, word], &program)
    })?;
    Ok(())
}

fn the_reader_s_memory_is_bounded_and_without_the_limit_it_is_not() -> Result<(), Failed> {
    // Two gibibytes, beyond the reader's gibibyte and a quarter.
    let (said, _) = run(&["limits", "memory"]);
    if said.as_deref() != Some("refused") {
        return Err(format!("memory beyond the limit taken: {said:?}").into());
    }
    let (said, _) = run(&["privileges", "memory"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

fn the_reader_s_descriptors_are_bounded_and_without_the_limit_they_are_not() -> Result<(), Failed> {
    // Nine more than its three: twelve, beyond its eight. EMFILE is 24.
    let (said, _) = run(&["limits", "descriptors"]);
    if said.as_deref() != Some("refused 24") {
        return Err(format!("descriptors beyond the limit held: {said:?}").into());
    }
    let (said, _) = run(&["privileges", "descriptors"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

fn a_write_into_a_file_ends_the_reader_and_without_the_limit_it_is_written() -> Result<(), Failed> {
    let directory = common::scratch();
    let file = directory.path().join("written");
    let target = file.to_string_lossy().into_owned();
    let mut probe = Probe::start(&["limits", "write", &target]);
    let said = probe.said();
    let ended = probe.ended();
    if said.is_some() || ended != ChildStatus::Killed(Signal::XFSZ) {
        return Err(format!("a write under the limit: {said:?}, {ended:?}").into());
    }
    let (said, _) = run(&["privileges", "write", &target]);
    if said.as_deref() != Some("ok")
        || std::fs::read(&file).map(|bytes| bytes.len()).ok() != Some(17)
    {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

fn the_reader_ends_at_its_processor_time_and_without_the_limit_goes_on() -> Result<(), Failed> {
    // The reader's own limit is a day, a backstop no test waits for: the
    // layer is held with a second of it, all else the reader's.
    let mut probe = Probe::start(&["short", "spin", "2"]);
    let said = probe.said();
    let ended = probe.ended();
    if said.is_some() || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("a reader beyond its time: {said:?}, {ended:?}").into());
    }
    let (said, _) = run(&["privileges", "spin", "2"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

/// A tar archive of one file, at `path`.
fn one_file(path: &Path) {
    let directory = path.parent().expect("a folder").join("one");
    common::lay_out(&directory, &[("one.txt", "one")]);
    common::created(
        path,
        Format {
            container: Container::Tar,
            compression: Compression::None,
        },
        &[directory.join("one.txt")],
    );
}

fn a_silent_reader_is_ended_at_its_deadline_and_a_working_one_answers() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("one.tar");
    one_file(&path);
    let quiet = Duration::from_millis(500);
    let began = Instant::now();
    let silent = reading::open(
        &Reader::at(linked(SILENT)).quiet_for(quiet),
        &path,
        &Limits::default(),
        &Control::new(),
    );
    let took = began.elapsed();
    match silent {
        Err(Error::Reader {
            source: Failure::Deadline { within: said, .. },
            ..
        }) if said == quiet && took >= quiet && took < Timeout::Answer.duration() => {}
        other => return Err(format!("a silent reader after {took:?}: {other:?}").into()),
    }
    // The control: the reader answers -- within the engine's own
    // deadline, which no load reaches first (section 5d, rule 45).
    let working = reading::open(
        &common::reader(),
        &path,
        &Limits::default(),
        &Control::new(),
    );
    if !working.is_ok_and(|archive| archive.listing.entries().len() == 1) {
        return Err("the working reader did not list the archive".into());
    }
    Ok(())
}

fn stop_ends_a_reader_that_works_on_and_without_it_the_work_goes_on() -> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("one.tar");
    one_file(&path);
    let control = std::sync::Arc::new(Control::new());
    let (sender, receiver) = std::sync::mpsc::channel();
    let opening = {
        let control = std::sync::Arc::clone(&control);
        std::thread::spawn(move || {
            let opened = reading::open(
                &Reader::at(linked(ENDLESS)),
                &path,
                &Limits::default(),
                &control,
            );
            let _ = sender.send(opened.map(drop));
        })
    };
    // The control: not stopped, the reader works on -- it says progress --
    // and the listing does not end.
    if receiver.recv_timeout(Duration::from_millis(500)).is_ok() {
        return Err("a reader that works on ended without Stop".into());
    }
    control.cancel();
    let stopped = receiver.recv_timeout(Timeout::Answer.duration());
    opening.join().map_err(|_| "the opening thread panicked")?;
    if !matches!(stopped, Ok(Err(Error::Cancelled))) {
        return Err(format!("Stop ended the reader with {stopped:?}").into());
    }
    Ok(())
}

fn a_reader_that_takes_no_request_is_ended_at_its_deadline_and_one_that_reads_takes_it()
-> Result<(), Failed> {
    let directory = common::scratch();
    // A tar archive of as many empty files as the deaf reader lists.
    let path = directory.path().join("many.tar");
    let mut writer = atomos_archive::tar::Writer::new(
        File::create(&path).expect("created"),
        atomos_archive::tar::Format::Pax,
    );
    for position in 0..DEAF_ENTRIES {
        let name = format!("file-{position}");
        writer
            .put(
                &atomos_archive::tar::Header::file(name.as_bytes(), 0),
                &mut std::io::empty(),
            )
            .expect("written");
    }
    writer.finish().expect("finished");
    let quiet = Duration::from_millis(500);
    // The breaker: the test's request of every entry finds no room, as the
    // reader reads nothing more, and the reader is ended at its deadline,
    // though it writes on.
    let deaf = reading::open(
        &Reader::at(linked(DEAF)).quiet_for(quiet),
        &path,
        &Limits::default(),
        &Control::new(),
    )
    .map_err(|error| format!("the deaf reader's listing: {error:?}"))?;
    let began = Instant::now();
    let tested = reading::test(&deaf, &Control::new());
    let took = began.elapsed();
    match tested {
        Err(Error::Reader {
            source: Failure::Deadline { within: said, .. },
            ..
        }) if said == quiet && took >= quiet && took < Timeout::Answer.duration() => {}
        other => return Err(format!("a deaf reader after {took:?}: {other:?}").into()),
    }
    // The control: the reader, which reads, takes the same request --
    // within the engine's own deadline, which no load reaches first.
    let working = reading::open(
        &common::reader(),
        &path,
        &Limits::default(),
        &Control::new(),
    )
    .map_err(|error| format!("the reader's listing: {error:?}"))?;
    reading::test(&working, &Control::new())
        .map_err(|error| format!("the reader's test of every entry: {error:?}"))?;
    Ok(())
}

fn data_beyond_or_short_of_an_entry_s_size_is_refused_and_the_reader_s_own_is_taken()
-> Result<(), Failed> {
    let directory = common::scratch();
    let path = directory.path().join("a.tar");
    let tree = directory.path().join("tree");
    common::lay_out(&tree, &[("a", "abcd")]);
    common::created(
        &path,
        Format {
            container: Container::Tar,
            compression: Compression::None,
        },
        &[tree.join("a")],
    );
    let extracted = |reader: &Reader, into: &str| {
        let out = directory.path().join(into);
        std::fs::create_dir(&out).expect("made");
        let archive = reading::open(reader, &path, &Limits::default(), &Control::new())?;
        let destination = Destination::open(&out)?;
        extraction::extract(
            &archive,
            &Extraction::default(),
            &destination,
            &Utc,
            &Control::new(),
        )?;
        Ok::<_, Error>(std::fs::read(out.join("a")).unwrap_or_default())
    };
    // The breakers: a reader that gives the file more data than its
    // listing's size, or less, is refused and ended.
    for (name, said) in [
        (OVERLONG, "more data than its size"),
        (TRUNCATED, "less data than its size"),
    ] {
        match extracted(&Reader::at(linked(name)), name) {
            Err(Error::Reader {
                source:
                    Failure::Breach {
                        breach: Breach::OutOfTurn { said: why },
                        ..
                    },
                ..
            }) if why == said => {}
            other => return Err(format!("the {name} reader's data: {other:?}").into()),
        }
    }
    // The control: the reader's own data, as long as the size, is taken.
    let taken = extracted(&common::reader(), "taken").map_err(|error| format!("{error:?}"))?;
    if taken != b"abcd" {
        return Err(format!("the reader's own data: {taken:?}").into());
    }
    Ok(())
}
