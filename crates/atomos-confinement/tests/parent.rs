// SPDX-License-Identifier: Apache-2.0

//! A helper started, asked and ended by the parent's side, and served by
//! the helper's (decision 0350): the one map, the one wait at each of its
//! states, the failures, and the end.
//!
//! The helper is this test binary itself, started as `helper` with how it
//! behaves: its `main` is `atomos_confinement::helper::main`, unconfined
//! -- the layers are `tests/confinement.rs`'s subject, the channel this
//! one's -- answering each request as the request says. Every wait is
//! bound by an event: a deadline that has passed, a cancel, a helper's
//! end, a full channel; none by a window of the wall clock (§5d rule 45).

mod common;

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use atomos_confinement::channel::{self, Breach, Fault, Messages, Received, Serving as _};
use atomos_confinement::helper::{self, Given};
use atomos_confinement::launch::Ending;
use atomos_confinement::parent::{Cancel, Deadline, Failure, Heard, Kept, Start, Started, Wake};
use atomos_syscall::fs::FileType;
use atomos_syscall::io::{Access, Kind};
use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;

use common::this_binary;

/// The first argument that makes this binary the helper.
const HELPER: &str = "helper";

/// The helper, as the tests name it.
const NAME: &str = "the test's helper";

/// The messages both ways: up to sixteen bytes, a regular file beside one
/// that begins with `f`; one that begins with `?` does not read.
struct Bytes;

atomos_error::error! {
    /// What does not read as [`Bytes`].
    #[error("a message of the test's does not read")]
    #[derive(Debug)]
    struct Unread;
}

impl Messages for Bytes {
    const LONGEST: usize = 16;
    type Message<'a> = &'a [u8];
    type Malformed = Unread;

    fn read(bytes: &[u8]) -> Result<&[u8], Unread> {
        match bytes.first() {
            Some(b'?') => Err(Unread),
            _ => Ok(bytes),
        }
    }

    fn descriptors(message: &&[u8]) -> &'static [FileType] {
        if message.first() == Some(&b'f') {
            &[FileType::RegularFile]
        } else {
            &[]
        }
    }
}

atomos_error::error! {
    /// The breach a test finds in an answer that read.
    #[derive(Debug)]
    enum Broken {
        /// The answer does not read.
        #[error("unread")]
        Unread(#[from] Unread),
        /// The answer is not the one the test asked for.
        #[error("unasked")]
        Unasked,
    }
}

/// A trial: its function, which fails with why.
type Check = fn() -> Result<(), Failed>;

/// The trials, each named for the function it runs.
const CHECKS: [(&str, Check); 13] = [
    (
        "an_exchange_hands_the_input_the_channel_and_the_further_inputs_by_the_one_map",
        an_exchange_hands_the_input_the_channel_and_the_further_inputs_by_the_one_map,
    ),
    (
        "a_helper_that_ends_after_its_last_message_has_the_message_read_first",
        a_helper_that_ends_after_its_last_message_has_the_message_read_first,
    ),
    (
        "a_helper_that_does_not_answer_by_its_deadline_is_ended",
        a_helper_that_does_not_answer_by_its_deadline_is_ended,
    ),
    (
        "a_cancel_ends_the_wait_at_each_state",
        a_cancel_ends_the_wait_at_each_state,
    ),
    (
        "a_wake_ends_the_wait_for_a_report_and_leaves_the_helper",
        a_wake_ends_the_wait_for_a_report_and_leaves_the_helper,
    ),
    (
        "a_wait_for_a_first_word_leaves_the_helper_at_its_deadline",
        a_wait_for_a_first_word_leaves_the_helper_at_its_deadline,
    ),
    (
        "a_breach_of_the_channel_or_of_the_protocol_ends_the_helper",
        a_breach_of_the_channel_or_of_the_protocol_ends_the_helper,
    ),
    (
        "a_message_whose_descriptors_the_receiver_cannot_hold_is_cut_and_refused",
        a_message_whose_descriptors_the_receiver_cannot_hold_is_cut_and_refused,
    ),
    (
        "a_channel_without_room_is_waited_for_until_the_deadline",
        a_channel_without_room_is_waited_for_until_the_deadline,
    ),
    (
        "a_helper_that_cannot_be_started_is_said",
        a_helper_that_cannot_be_started_is_said,
    ),
    (
        "a_dropped_helper_is_ended_and_waited_for",
        a_dropped_helper_is_ended_and_waited_for,
    ),
    (
        "a_kept_helper_is_another_for_another_origin",
        a_kept_helper_is_another_for_another_origin,
    ),
    (
        "a_helper_whose_request_is_refused_or_whose_inputs_are_not_handed_ends_its_work",
        a_helper_whose_request_is_refused_or_whose_inputs_are_not_handed_ends_its_work,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(HELPER) {
        behave(&arguments[2..]);
    }
    let tests: Vec<Trial> = CHECKS
        .into_iter()
        .map(|(name, check)| Trial::test(name, check))
        .collect();
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

// ---------------------------------------------------------------------------
// The helper: this binary, started as `helper <how> <further>`.
// ---------------------------------------------------------------------------

/// The helper's life: `arguments` say how it behaves -- `serving`;
/// `deaf`, which never reads; or `full`, at its limit of descriptors --
/// and how many further inputs it takes.
fn behave(arguments: &[String]) -> ! {
    let further = arguments
        .get(1)
        .and_then(|count| count.parse().ok())
        .unwrap_or(0);
    let kinds = vec![Kind::File(Access::ReadWrite); further];
    let how = arguments.first().map_or("", String::as_str);
    helper::main(
        NAME,
        &kinds,
        |_| {},
        |given, ()| match how {
            "deaf" => loop {
                std::thread::park();
            },
            "full" => full(given),
            _ => served(given),
        },
    )
}

/// The helper at its limit of descriptors: no descriptor more may be
/// opened, so the kernel cuts the descriptors of the next message it
/// receives (`MSG_CTRUNC`); what that message reads as is said back --
/// `truncated` for [`Breach::Truncated`] -- and the helper waits.
fn full(given: &mut Given) -> helper::Ended<Unread> {
    use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
    // The lowest descriptor free is how many it holds: its limit, then.
    let lowest = atomos_syscall::io::dup(&given.channel).map(|copy| {
        use std::os::fd::AsRawFd as _;
        u64::try_from(copy.as_raw_fd()).unwrap_or(0)
    });
    let limited = lowest.and_then(|lowest| {
        let maximum = getrlimit(Resource::Nofile)?.maximum;
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(lowest),
                maximum,
            },
        )
    });
    let mut buffer = vec![0; Bytes::LONGEST];
    let said: &[u8] = match limited.and_then(|()| given.channel.request(&mut buffer)) {
        Ok(Some(frame)) => match frame.read::<Bytes>(&buffer) {
            Err(Fault::Breach(Breach::Truncated)) => b"truncated",
            Err(_) => b"another",
            Ok(_) => b"whole",
        },
        Ok(None) | Err(_) => b"none",
    };
    let _ = given.channel.answer(said, &[]);
    loop {
        std::thread::park();
    }
}

/// Each request answered as it says: `input` by the first bytes of the
/// input, `count` by how many further inputs came, `exit` by `bye` and
/// the helper's exit with 3, `long` by a message over the bound, `hand a
/// file` by a message that carries a file where its kind carries none, `bad` by
/// one that does not read, `mute` and `late` by nothing -- `late` by its
/// answer once `go` comes --; any other by itself, its descriptors beside.
fn served(given: &mut Given) -> helper::Ended<Unread> {
    let Given {
        input,
        channel,
        further,
    } = given;
    let mut late = false;
    helper::serve::<Bytes>(channel, |received| {
        let send = |message: &[u8], descriptors: &[BorrowedFd<'_>]| {
            channel
                .answer(message, descriptors)
                .map_err(std::io::Error::from)
        };
        match received.message {
            b"input" => {
                let mut bytes = [0; 3];
                let _ = input.read(&mut bytes);
                send(&bytes, &[])
            }
            b"count" => send(further.len().to_string().as_bytes(), &[]),
            b"exit" => {
                let _ = send(b"bye", &[]);
                std::process::exit(3)
            }
            b"long" => send(&[b'x'; 17], &[]),
            b"hand a file" => send(b"x", &[input.as_fd()]),
            b"bad" => send(b"?", &[]),
            b"mute" => Ok(()),
            b"late" => {
                late = true;
                Ok(())
            }
            b"go" if late => send(b"late", &[]),
            message => {
                let descriptors: Vec<BorrowedFd<'_>> = received
                    .descriptors
                    .iter()
                    .map(|file| file.as_fd())
                    .collect();
                send(message, &descriptors)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// The parent: the tests.
// ---------------------------------------------------------------------------

/// The helper started as `how`, with `input` and `further` inputs.
fn started(how: &str, input: Option<&File>, further: &[&File]) -> Started {
    let binary = this_binary();
    let count = further.len().to_string();
    let arguments = [OsStr::new(HELPER), OsStr::new(how), OsStr::new(&count)];
    let further: Vec<BorrowedFd<'_>> = further.iter().map(|file| file.as_fd()).collect();
    Started::start::<Broken>(&Start {
        name: NAME,
        program: &binary,
        arguments: &arguments,
        input: input.map(File::as_fd),
        further: &further,
    })
    .unwrap_or_else(|error| panic!("the helper: {}", atomos_error::said(&error)))
}

/// A wait long enough for any answer a helper gives.
fn answering() -> Deadline {
    Deadline::after(Timeout::Answer.duration())
}

/// A deadline that has passed already.
fn passed() -> Deadline {
    Deadline::after(Duration::ZERO)
}

/// `request` sent to `helper` and its answer, waited for by `deadline`.
fn asked(
    helper: &mut Started,
    request: &[u8],
    deadline: &Deadline,
    cancel: Option<&Cancel>,
) -> Result<(Vec<u8>, usize), Failure<Broken>> {
    helper.send(request, &[], &answering(), None)?;
    answer(helper, deadline, cancel)
}

/// `helper`'s next answer, by `deadline`: its bytes and how many
/// descriptors came beside it.
fn answer(
    helper: &mut Started,
    deadline: &Deadline,
    cancel: Option<&Cancel>,
) -> Result<(Vec<u8>, usize), Failure<Broken>> {
    let mut buffer = Vec::new();
    let received = helper.receive::<Bytes, Broken>(&mut buffer, deadline, cancel)?;
    Ok((received.message.to_vec(), received.descriptors.len()))
}

/// `condition`, or a failure that says `what`.
fn held(condition: bool, what: impl FnOnce() -> String) -> Result<(), Failed> {
    if condition {
        Ok(())
    } else {
        Err(Failed::from(what()))
    }
}

/// Whether `helper` was ended by its parent: killed, as a parent ends one.
fn killed(helper: &mut Started) -> Result<(), Failed> {
    let ended = helper.end();
    held(
        matches!(ended, Ok(ChildStatus::Killed(Signal::KILL))),
        || format!("the helper was not ended by its parent: {ended:?}"),
    )
}

/// A file of the tests' holding `bytes`, read from its start.
fn file(bytes: &[u8]) -> File {
    let mut file = tempfile::tempfile().expect("a file");
    file.write_all(bytes).expect("written");
    file.seek(SeekFrom::Start(0)).expect("rewound");
    file
}

fn an_exchange_hands_the_input_the_channel_and_the_further_inputs_by_the_one_map()
-> Result<(), Failed> {
    let (input, first, second) = (file(b"abc"), file(b""), file(b""));
    let mut helper = started("serving", Some(&input), &[&first, &second]);
    let deadline = answering();
    let said = asked(&mut helper, b"input", &deadline, None);
    held(matches!(&said, Ok((bytes, 0)) if bytes == b"abc"), || {
        format!("the input: {said:?}")
    })?;
    let said = asked(&mut helper, b"count", &deadline, None);
    held(matches!(&said, Ok((bytes, 0)) if bytes == b"2"), || {
        format!("the further inputs: {said:?}")
    })?;
    // A message with a file beside it comes back with the file.
    helper
        .send::<Broken>(b"file it", &[first.as_fd()], &deadline, None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = answer(&mut helper, &deadline, None);
    held(
        matches!(&said, Ok((bytes, 1)) if bytes == b"file it"),
        || format!("a file beside: {said:?}"),
    )?;
    // Without input, the helper's descriptor 0 is the null device.
    let mut alone = started("serving", None, &[]);
    let said = asked(&mut alone, b"input", &deadline, None);
    held(
        matches!(&said, Ok((bytes, 0)) if bytes == &[0, 0, 0]),
        || format!("no input: {said:?}"),
    )
}

fn a_helper_that_ends_after_its_last_message_has_the_message_read_first() -> Result<(), Failed> {
    let mut helper = started("serving", None, &[]);
    let deadline = answering();
    let said = asked(&mut helper, b"exit", &deadline, None);
    held(matches!(&said, Ok((bytes, 0)) if bytes == b"bye"), || {
        format!("its last message: {said:?}")
    })?;
    let said = answer(&mut helper, &deadline, None);
    held(
        matches!(
            said,
            Err(Failure::Ended {
                ending: Ending(ChildStatus::Exited(3)),
                ..
            })
        ),
        || format!("its end: {said:?}"),
    )
}

fn a_helper_that_does_not_answer_by_its_deadline_is_ended() -> Result<(), Failed> {
    // One that never answers.
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"mute", &passed(), None);
    held(
        matches!(said, Err(Failure::Deadline { within, .. }) if within == Duration::ZERO),
        || format!("a mute helper: {said:?}"),
    )?;
    // One that answers after its deadline is refused at the wait's seam,
    // on the moved clock (`parent::tests`): here no wall-clock window
    // could make an answer come late (§5d rule 45).
    killed(&mut helper)
}

fn a_cancel_ends_the_wait_at_each_state() -> Result<(), Failed> {
    // Cancelled before the wait.
    let cancel = Cancel::new();
    cancel.cancel();
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"mute", &answering(), Some(&cancel));
    held(matches!(said, Err(Failure::Cancelled { .. })), || {
        format!("cancelled before: {said:?}")
    })?;
    killed(&mut helper)?;
    // Cancelled by another thread while the wait has no deadline: only
    // the cancel's descriptor can end it.
    let cancel = Arc::new(Cancel::new());
    let mut helper = started("serving", None, &[]);
    helper
        .send::<Broken>(b"mute", &[], &answering(), None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let cancelling = {
        let cancel = Arc::clone(&cancel);
        std::thread::spawn(move || cancel.cancel())
    };
    let mut buffer = Vec::new();
    let said = helper
        .receive::<Bytes, Broken>(&mut buffer, &Deadline::after(Duration::MAX), Some(&cancel))
        .map(|_| ());
    let _ = cancelling.join();
    held(matches!(said, Err(Failure::Cancelled { .. })), || {
        format!("cancelled while waiting: {said:?}")
    })?;
    killed(&mut helper)?;
    // Cancelled after an answer: the answer stands, the next wait ends.
    let cancel = Cancel::new();
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"one", &answering(), Some(&cancel));
    held(matches!(&said, Ok((bytes, 0)) if bytes == b"one"), || {
        format!("an answer before the cancel: {said:?}")
    })?;
    cancel.cancel();
    let said = answer(&mut helper, &answering(), Some(&cancel));
    held(matches!(said, Err(Failure::Cancelled { .. })), || {
        format!("cancelled after: {said:?}")
    })?;
    killed(&mut helper)?;
    // Cancelled while it waits for room.
    let mut helper = started("deaf", None, &[]);
    let cancel = Cancel::new();
    cancel.cancel();
    let said = filled(&mut helper, &answering(), Some(&cancel));
    held(matches!(said, Failure::Cancelled { .. }), || {
        format!("cancelled waiting for room: {said:?}")
    })?;
    killed(&mut helper)
}

/// What `heard` heard: woken, or the message's bytes; or why not.
fn heard_as(
    heard: Result<Heard<Received<&[u8]>>, Failure<Broken>>,
) -> Result<Option<Vec<u8>>, Failure<Broken>> {
    heard.map(|heard| match heard {
        Heard::Message(received) => Some(received.message.to_vec()),
        Heard::Woken => None,
    })
}

fn a_wake_ends_the_wait_for_a_report_and_leaves_the_helper() -> Result<(), Failed> {
    // Rung by another thread while the wait has no deadline: only the
    // wake's descriptor can end it, and the helper is kept.
    let mut helper = started("serving", None, &[]);
    helper
        .send::<Broken>(b"late", &[], &answering(), None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let wake = Arc::new(Wake::new());
    let waking = {
        let wake = Arc::clone(&wake);
        std::thread::spawn(move || wake.ring())
    };
    let mut buffer = Vec::new();
    let said = heard_as(helper.heard::<Bytes, Broken>(&mut buffer, &Deadline::never(), &wake));
    let _ = waking.join();
    held(matches!(said, Ok(None)), || format!("woken: {said:?}"))?;
    // The wake quieted by the wait it ended: the next wait hears the
    // helper's answer, once it is told to give it.
    helper
        .send::<Broken>(b"go", &[], &answering(), None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = heard_as(helper.heard::<Bytes, Broken>(&mut buffer, &answering(), &wake));
    held(matches!(&said, Ok(Some(bytes)) if bytes == b"late"), || {
        format!("the answer after the wake: {said:?}")
    })?;
    // Rung before the wait: the wait ends at once.
    wake.ring();
    let said = heard_as(helper.heard::<Bytes, Broken>(&mut buffer, &answering(), &wake));
    held(matches!(said, Ok(None)), || {
        format!("rung before: {said:?}")
    })?;
    // Its end ends the wait as a receive's: its last message first.
    helper
        .send::<Broken>(b"exit", &[], &answering(), None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = heard_as(helper.heard::<Bytes, Broken>(&mut buffer, &answering(), &wake));
    held(matches!(&said, Ok(Some(bytes)) if bytes == b"bye"), || {
        format!("its last message: {said:?}")
    })?;
    let said = heard_as(helper.heard::<Bytes, Broken>(&mut buffer, &answering(), &wake));
    held(
        matches!(
            said,
            Err(Failure::Ended {
                ending: Ending(ChildStatus::Exited(3)),
                ..
            })
        ),
        || format!("its end: {said:?}"),
    )
}

/// `helper`'s next message as [`Started::awaited`] waits for it, by
/// `deadline`: its bytes, or none where the deadline came first.
fn awaited(helper: &mut Started, deadline: &Deadline) -> Result<Option<Vec<u8>>, Failure<Broken>> {
    let mut buffer = Vec::new();
    helper
        .awaited::<Bytes, Broken>(&mut buffer, deadline)
        .map(|received| received.map(|received| received.message.to_vec()))
}

/// Verifies: decision 0350 (the wait), measurement 0554 (a start is no
/// fault of the helper's).
/// Technique: state transition (a helper that has not said its word by a
/// deadline that passed; told to, it says it; then its last message and
/// its end). Oracle: specification (the deadline's wait answers none and
/// leaves the helper as it is -- its word comes after --; its end ends the
/// wait as a receive's, its last message first). The deadline is one that
/// has passed: an event, never a window of the wall clock (§5d rule 45).
fn a_wait_for_a_first_word_leaves_the_helper_at_its_deadline() -> Result<(), Failed> {
    let mut helper = started("serving", None, &[]);
    helper
        .send::<Broken>(b"late", &[], &answering(), None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = awaited(&mut helper, &passed());
    held(matches!(said, Ok(None)), || {
        format!("by a deadline that passed: {said:?}")
    })?;
    // Left as it was: its word comes once it is told to give it.
    helper
        .send::<Broken>(b"go", &[], &answering(), None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = awaited(&mut helper, &answering());
    held(matches!(&said, Ok(Some(bytes)) if bytes == b"late"), || {
        format!("its word after the deadline: {said:?}")
    })?;
    helper
        .send::<Broken>(b"exit", &[], &answering(), None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = awaited(&mut helper, &answering());
    held(matches!(&said, Ok(Some(bytes)) if bytes == b"bye"), || {
        format!("its last message: {said:?}")
    })?;
    let said = awaited(&mut helper, &answering());
    held(
        matches!(
            said,
            Err(Failure::Ended {
                ending: Ending(ChildStatus::Exited(3)),
                ..
            })
        ),
        || format!("its end: {said:?}"),
    )
}

/// Requests sent to a helper that reads none, until a send fails: how.
fn filled(helper: &mut Started, deadline: &Deadline, cancel: Option<&Cancel>) -> Failure<Broken> {
    loop {
        if let Err(failure) = helper.send(b"unread", &[], deadline, cancel) {
            return failure;
        }
    }
}

/// Verifies: decision 0350 (a truncated control part is a breach).
/// Technique: breaker -- a receiver at its limit of descriptors, so that
/// the kernel itself cuts the descriptors of a message (`MSG_CTRUNC`),
/// not a frame the test makes. Oracle: specification: the frame reads as
/// [`Breach::Truncated`], never as a message.
fn a_message_whose_descriptors_the_receiver_cannot_hold_is_cut_and_refused() -> Result<(), Failed> {
    let deadline = answering();
    let mut helper = started("full", None, &[]);
    let beside = file(b"");
    helper
        .send::<Broken>(b"f", &[beside.as_fd()], &deadline, None)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = answer(&mut helper, &deadline, None);
    held(
        matches!(&said, Ok((bytes, 0)) if bytes == b"truncated"),
        || format!("a message cut by the kernel: {said:?}"),
    )?;
    killed(&mut helper)
}

fn a_breach_of_the_channel_or_of_the_protocol_ends_the_helper() -> Result<(), Failed> {
    let deadline = answering();
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"long", &deadline, None);
    held(
        matches!(
            said,
            Err(Failure::Frame {
                breach: Breach::Oversized {
                    length: 17,
                    longest: 16
                },
                ..
            })
        ),
        || format!("a message over the bound: {said:?}"),
    )?;
    killed(&mut helper)?;
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"hand a file", &deadline, None);
    held(
        matches!(
            said,
            Err(Failure::Frame {
                breach: Breach::Descriptors {
                    came: 1,
                    expected: 0
                },
                ..
            })
        ),
        || format!("a file unasked: {said:?}"),
    )?;
    killed(&mut helper)?;
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"bad", &deadline, None);
    held(
        matches!(
            said,
            Err(Failure::Breach {
                breach: Broken::Unread(_),
                ..
            })
        ),
        || format!("a message that does not read: {said:?}"),
    )?;
    killed(&mut helper)?;
    // A breach its client finds in a message that read.
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"one", &deadline, None);
    held(said.is_ok(), || format!("an answer: {said:?}"))?;
    let failure = helper.breached(Broken::Unasked);
    held(
        matches!(
            failure,
            Failure::Breach {
                breach: Broken::Unasked,
                ..
            }
        ),
        || format!("the client's breach: {failure:?}"),
    )?;
    // Ended already: ending it again says how it ended.
    killed(&mut helper)
}

fn a_channel_without_room_is_waited_for_until_the_deadline() -> Result<(), Failed> {
    let mut helper = started("deaf", None, &[]);
    let said = filled(&mut helper, &passed(), None);
    held(matches!(said, Failure::Deadline { .. }), || {
        format!("a full channel: {said:?}")
    })?;
    killed(&mut helper)?;
    // A helper gone is not sent to: the wait for its answer says how it
    // ended.
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"exit", &answering(), None);
    held(said.is_ok(), || format!("its last message: {said:?}"))?;
    let _ = answer(&mut helper, &answering(), None);
    let sent = helper.send::<Broken>(b"one", &[], &answering(), None);
    held(sent.is_ok(), || {
        format!("a send to a helper gone: {sent:?}")
    })?;
    // A send the channel refuses is said, before a call, the helper kept:
    // more descriptors than one message may carry.
    let mut helper = started("serving", None, &[]);
    let many = file(b"");
    let descriptors = vec![many.as_fd(); 254];
    let sent = helper.send::<Broken>(b"f", &descriptors, &answering(), None);
    held(
        matches!(
            sent,
            Err(Failure::Channel {
                source: channel::Error::Breach(Breach::TooManyDescriptors(254)),
                ..
            })
        ),
        || format!("too many descriptors: {sent:?}"),
    )?;
    let said = asked(&mut helper, b"one", &answering(), None);
    held(said.is_ok(), || format!("kept: {said:?}"))
}

fn a_helper_that_cannot_be_started_is_said() -> Result<(), Failed> {
    let started = Started::start::<Broken>(&Start {
        name: NAME,
        program: std::path::Path::new("/nonexistent/atomos-helper"),
        arguments: &[],
        input: None,
        further: &[],
    });
    held(
        matches!(&started, Err(Failure::Start { helper: NAME, .. })),
        || format!("{started:?}"),
    )?;
    let said = started
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error));
    held(
        said.as_ref()
            .is_err_and(|said| said.starts_with("the test's helper could not be started: ")),
        || format!("{said:?}"),
    )
}

fn a_dropped_helper_is_ended_and_waited_for() -> Result<(), Failed> {
    let helper = started("serving", None, &[]);
    let process = helper.pidfd().try_clone_to_owned().expect("a copy");
    drop(helper);
    let waited = atomos_syscall::process::waitid_pidfd(
        &process,
        atomos_syscall_process::process::WaitIdOptions::EXITED,
    );
    held(waited == Err(Errno::CHILD), || {
        format!("waited for already: {waited:?}")
    })
}

fn a_kept_helper_is_another_for_another_origin() -> Result<(), Failed> {
    let mut kept: Kept<&str> = Kept::new(Timeout::Answer.duration());
    let now = std::time::Instant::now();
    let start = || -> Result<Started, Failure<Broken>> { Ok(started("serving", None, &[])) };
    let first = kept
        .helper("folder", now, start)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?
        .pidfd()
        .try_clone_to_owned()
        .expect("a copy");
    let same = kept
        .helper("folder", now, start)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = asked(same, b"one", &answering(), None);
    held(said.is_ok(), || format!("kept: {said:?}"))?;
    kept.helper("another", now, start)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let waited = atomos_syscall::process::waitid_pidfd(
        &first,
        atomos_syscall_process::process::WaitIdOptions::EXITED,
    );
    held(waited == Err(Errno::CHILD), || {
        format!("the first ended and waited for: {waited:?}")
    })
}

fn a_helper_whose_request_is_refused_or_whose_inputs_are_not_handed_ends_its_work()
-> Result<(), Failed> {
    // A request that does not read: the helper says why its work ended,
    // and exits.
    let mut helper = started("serving", None, &[]);
    let said = asked(&mut helper, b"?", &answering(), None);
    held(
        matches!(
            said,
            Err(Failure::Ended {
                ending: Ending(ChildStatus::Exited(0)),
                ..
            })
        ),
        || format!("a request refused: {said:?}"),
    )?;
    // Told to take two further inputs and handed one: its descriptors
    // could not be taken, and it exits without serving.
    let binary = this_binary();
    let arguments = [OsStr::new(HELPER), OsStr::new("serving"), OsStr::new("2")];
    let one = file(b"");
    let mut helper = Started::start::<Broken>(&Start {
        name: NAME,
        program: &binary,
        arguments: &arguments,
        input: None,
        further: &[one.as_fd()],
    })
    .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let said = answer(&mut helper, &answering(), None);
    held(
        matches!(
            said,
            Err(Failure::Ended {
                ending: Ending(ChildStatus::Exited(0)),
                ..
            })
        ),
        || format!("inputs not handed: {said:?}"),
    )
}
