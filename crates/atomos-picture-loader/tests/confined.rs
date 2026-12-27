// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper confined: its list of system calls, the trace of its
//! reference work; what its confinement refuses (decision 0139, rules
//! R22.52); a JPEG opened through the program's side under the helper's own
//! confinement, end to end, also while the person's other processes hold
//! more descriptors in flight than the helper may open, and why it hands
//! over none (decision 0247 §3); the helpers it finds by descent exactly
//! those it started; and the first frame's processor time against its
//! budget (rule R22.7, measurement 0173).
//!
//! The helper of the trace, the breakers and the budget is this binary
//! itself, started as the probe: its `main` takes its descriptors as the
//! helper does, lays the layers it is told -- the helper's own
//! (`atomos_picture_loader::confine`), the same with a list of every call
//! for the trace, or some of them -- and then does the helper's work
//! (`atomos_picture_loader::work`) and, once that has ended, ends as the
//! helper's program does; or it makes an attack, says what came of it on
//! its channel and waits there until the test ends it. Each breaker runs
//! its attack under the layer that refuses it and, as its control, without
//! that layer, where it succeeds. The end-to-end tests start the helper as
//! Cargo built it.
//!
//! The list is `data/system-calls`, compiled into the helper:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work,
//! and a call the work starts to make that the list does not hold fails
//! [`the_list_is_the_trace_of_the_work`] until it is.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Barrier, OnceLock};
use std::time::{Duration, Instant};

use atomos_confinement::launch::{self, Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, forbid_privileges, limit_resources, restrict_access, restrict_system_calls,
};
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_picture::client::{Error, Loader};
use atomos_picture::protocol::{
    self, Colour, Format, LONGEST_MESSAGE, MemoryFormat, Message, Refusal, Request, Space,
};
use atomos_picture_loader::decode;
use atomos_picture_loader::{LIMITS, answer, given, memory, resized, system_calls, work};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::fcntl_getfl;
use atomos_syscall::io::{fcntl_getfd, retry_on_intr};
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
use atomos_syscall::process::{ChildStatus, sched_getaffinity, sched_setaffinity};
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_testkit::run::{Bound, Overrun};
use atomos_testkit::timeout::Timeout;
use libtest_mimic::{Arguments, Failed, Trial};
use moxcms::ColorProfile;

use common::{difference, frames, images};

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The list's file, which a blessed run writes.
const LIST_FILE: &str = "data/system-calls";

/// The helper, as Cargo built it for the tests.
const HELPER: &str = env!("CARGO_BIN_EXE_atomos-picture-loader");

/// The first frame's budget of processor time, in nanoseconds, from a
/// 24-megapixel JPEG to the frame a screen of 2560 by 1600 shows -- the
/// helper's start, confinement, reading, metadata, decoding, resizing and
/// handing over together (measurement 0173). Built as an image ships it,
/// the research's 100 ms. A test build is held to 140 ms: its metadata
/// reader is unoptimised (14 ms against 2) and its decoders are optimised
/// without link-time optimisation. Judged on the runs that had their core
/// to themselves ([`budget_runs`]). The time is the helper's first
/// thread's: it decodes, and filters the first of the resize's even bands
/// while the others run, so that it is the time from the request to the
/// frame on an idle machine (all its threads together take about half as
/// much again). In linear
/// light, decoded at a half and filtered on eight threads, the helper
/// took 88 to 93 ms as shipped and 100 to 111 in a test build (measurement
/// 0173, its second addendum).
const BUDGET_NANOSECONDS: u64 = if cfg!(debug_assertions) {
    140_000_000
} else {
    100_000_000
};

/// The most the helper's first frame may take, in hundredths of the
/// processor time the same decode and resize take in the test's own
/// process beside it: what the helper adds -- its start, confinement,
/// metadata and handing over -- held in every run, as a busy machine slows
/// both alike. Measured at 114 to 117 built as an image ships it and 114
/// in a test build, quiet; the reference is its first thread's alike.
const OVERHEAD_PERCENT: u64 = 160;

/// The runs alone on their core the absolute budget is judged by: the
/// least time of nine at least ([`judged`]).
const BUDGET_RUNS: usize = 9;

/// The runs the budget takes at the most: three for each it judges, so
/// that a machine whose cores are shared two runs in three still gives
/// nine alone.
const MOST_BUDGET_RUNS: usize = 3 * BUDGET_RUNS;

/// The screen a first frame is made for.
const SCREEN: (u32, u32) = (2560, 1600);

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    let tests = vec![
        Trial::test(
            "the_list_is_the_trace_of_the_work",
            the_list_is_the_trace_of_the_work,
        ),
        Trial::test(
            "a_helper_whose_channel_fails_ends_its_work_and_is_ended_by_its_filter",
            a_helper_whose_channel_fails_ends_its_work_and_is_ended_by_its_filter,
        ),
        Trial::test(
            "the_probe_ends_its_work_as_the_helper_s_program_does",
            the_probe_ends_its_work_as_the_helper_s_program_does,
        ),
        Trial::test(
            "landlock_refuses_the_helper_a_file_and_without_it_the_file_opens",
            landlock_refuses_the_helper_a_file_and_without_it_the_file_opens,
        ),
        Trial::test(
            "the_filter_ends_the_helper_at_a_path_opened_and_at_a_call_off_its_list",
            the_filter_ends_the_helper_at_a_path_opened_and_at_a_call_off_its_list,
        ),
        Trial::test(
            "a_jpeg_is_opened_through_the_loader_under_the_helpers_own_confinement",
            a_jpeg_is_opened_through_the_loader_under_the_helpers_own_confinement,
        ),
        Trial::test(
            "a_picture_handed_as_a_sealed_copy_is_the_frame_its_file_gives",
            a_picture_handed_as_a_sealed_copy_is_the_frame_its_file_gives,
        ),
        Trial::test(
            "the_helpers_found_are_exactly_those_started",
            the_helpers_found_are_exactly_those_started,
        ),
        Trial::test(
            "a_frame_is_handed_over_while_the_person_has_more_descriptors_in_flight_than_the_helper_may_open",
            a_frame_is_handed_over_while_the_person_has_more_descriptors_in_flight_than_the_helper_may_open,
        ),
        Trial::test(
            "the_helper_hands_over_no_descriptor_whose_send_depends_on_the_persons_other_processes",
            the_helper_hands_over_no_descriptor_whose_send_depends_on_the_persons_other_processes,
        ),
        Trial::test(
            "the_loader_says_a_refusal_and_goes_on_and_refuses_what_it_cannot_hand_over",
            the_loader_says_a_refusal_and_goes_on_and_refuses_what_it_cannot_hand_over,
        ),
        Trial::test(
            "the_filter_lets_fcntl_run_only_to_read_a_descriptors_own_flags",
            the_filter_lets_fcntl_run_only_to_read_a_descriptors_own_flags,
        ),
        Trial::test(
            "a_helper_that_does_not_answer_or_ends_early_is_said_as_such",
            a_helper_that_does_not_answer_or_ends_early_is_said_as_such,
        ),
        Trial::test(
            "a_wait_for_an_answer_finds_a_hanging_helper_by_its_own_time_and_says_an_ended_one",
            a_wait_for_an_answer_finds_a_hanging_helper_by_its_own_time_and_says_an_ended_one,
        ),
        atomos_testkit::budget::trial(
            "the_first_frame_of_a_24_megapixel_jpeg_is_within_its_budget",
            the_first_frame_of_a_24_megapixel_jpeg_is_within_its_budget,
        ),
        Trial::test(
            "the_budget_says_whether_it_judged_its_absolute_number",
            the_budget_says_whether_it_judged_its_absolute_number,
        ),
        Trial::test("the_first_frame_measured", the_first_frame_measured).with_ignored_flag(true),
    ];
    // One test at a time: the budget is processor time, which a test
    // tracing or starting helpers beside it would inflate.
    let mut options = Arguments::from_args();
    options.test_threads = Some(1);
    libtest_mimic::run(&options, tests).exit();
}

// ---------------------------------------------------------------------------
// The probe: the helper, in this binary.
// ---------------------------------------------------------------------------

/// The probe's work: `arguments` are the layers -- `helper` (the helper's
/// own), `traced` (its limits, and a list of every call), or some of
/// `limits`, `privileges`, `access` and `calls` (its list) -- and what to
/// do: `work` (the helper's, ended as its program ends it), `ready` (say
/// so), `silent` (nothing, as a helper that hangs), `open` (a file),
/// `descriptor` (its channel sent on itself), `flags` (its channel's own
/// flags read, `F_GETFD`), `status` (its channel's status flags read,
/// `F_GETFL`) or `socket` (a call off the list). Never returns: it waits on
/// its channel until it is ended, or, its work ended, ends as the helper
/// does.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    let Ok(given) = given() else {
        std::process::exit(90)
    };
    let said = match lay(argument(0)) {
        Err(error) => Some(format!("layer {}", atomos_error::said(&error))),
        Ok(()) => match argument(1) {
            // The helper's work and its end, as its program has them
            // (`src/main.rs`): why the work ended is said on standard
            // error, then its exit is a call off its list, at which its
            // filter ends it. A work that ended is told to the test as the
            // helper's end, at once and with its cause -- never waited out
            // as a helper that hangs.
            "work" => {
                // Held to the exit, as the program holds its descriptors.
                let mut given = Ok(given);
                work(&mut given);
                std::process::exit(0);
            }
            "ready" => Some("ok".to_owned()),
            "silent" => None,
            "open" => Some(match std::fs::File::open("/etc/hostname") {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
            }),
            // What it says is the message the descriptor came beside, or
            // why it was refused.
            "descriptor" => sendmsg(
                &given.channel,
                b"descriptor",
                &[given.channel.as_fd()],
                SendFlags::NOSIGNAL,
            )
            .err()
            .map(|error| format!("refused {}", error.raw_os_error())),
            // What it says is the command run, or why it was refused.
            "flags" => Some(fcntl_getfd(&given.channel).map_or_else(
                |error| format!("refused {}", error.raw_os_error()),
                |_| "flags".to_owned(),
            )),
            "status" => Some(fcntl_getfl(&given.channel).map_or_else(
                |error| format!("refused {}", error.raw_os_error()),
                |_| "status".to_owned(),
            )),
            "socket" => Some(match std::net::UdpSocket::bind("127.0.0.1:0") {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
            }),
            other => Some(format!("unknown action {other:?}")),
        },
    };
    if let Some(said) = said {
        let _ = given.channel.send(said.as_bytes());
    }
    // It waits as the helper waits for a request, by the call on its list.
    loop {
        if recvmsg(&given.channel, &mut [0; 1], RecvFlags::empty()).is_err() {
            std::process::exit(0);
        }
    }
}

/// The layers named, laid in their order.
fn lay(layers: &str) -> Result<(), layers::Error> {
    match layers {
        "helper" => {
            atomos_picture_loader::confine();
            Ok(())
        }
        "traced" => {
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &AllowList::traced_run(),
            });
            Ok(())
        }
        some => {
            let named: Vec<&str> = some.split(',').collect();
            if named.contains(&"limits") {
                limit_resources(&LIMITS)?;
            }
            if named.contains(&"privileges") {
                forbid_privileges()?;
            }
            if named.contains(&"access") {
                restrict_access()?;
            }
            if named.contains(&"calls") {
                restrict_system_calls(&system_calls())?;
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// The test's side.
// ---------------------------------------------------------------------------

/// This binary, as the probe's program.
fn this_binary() -> PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's binary: {}", atomos_error::said(&error)))
}

/// A probe started with `arguments` -- its channel the test's, and
/// `picture` as its descriptor 0 where there is one -- or traced where
/// `traced`.
struct Probe {
    helper: Helper,
    channel: UnixDatagram,
}

/// The probe's descriptors and arguments, for `then`.
#[expect(
    clippy::disallowed_methods,
    reason = "the helper inherits the test's standard error for its journal line; nothing is written to it here (CONTRIBUTING.md §6b)"
)]
fn started<T>(
    arguments: &[&str],
    picture: Option<&std::fs::File>,
    environment: &[OsString],
    said: Option<BorrowedFd<'_>>,
    then: impl FnOnce(&Program<'_>) -> T,
) -> (T, UnixDatagram) {
    let (channel, theirs) = UnixDatagram::pair().expect("a channel");
    let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
    all.extend(arguments.iter().map(OsStr::new));
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let standard_error = std::io::stderr();
    let said = said.unwrap_or_else(|| standard_error.as_fd());
    let mut descriptors: Vec<(BorrowedFd<'_>, RawFd)> = vec![(theirs.as_fd(), 1), (said, 2)];
    descriptors.extend(picture.map(|picture| (picture.as_fd(), 0)));
    let binary = this_binary();
    let made = then(&Program {
        path: &binary,
        arguments: &all,
        descriptors: &descriptors,
        environment: &environment,
    });
    (made, channel)
}

impl Probe {
    fn start(arguments: &[&str], picture: Option<&std::fs::File>) -> Self {
        Self::start_in(arguments, picture, &launch::environment())
    }

    /// The probe started in `environment`, not the launcher's.
    fn start_in(
        arguments: &[&str],
        picture: Option<&std::fs::File>,
        environment: &[OsString],
    ) -> Self {
        let (helper, channel) = started(arguments, picture, environment, None, Helper::start);
        let helper =
            helper.unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
        Self { helper, channel }
    }

    /// Started as [`Probe::start`] starts it, its standard error `said`
    /// where there is one, the test's own where not.
    fn start_saying(
        arguments: &[&str],
        picture: Option<&std::fs::File>,
        said: Option<BorrowedFd<'_>>,
    ) -> Self {
        let (helper, channel) = started(
            arguments,
            picture,
            &launch::environment(),
            said,
            Helper::start,
        );
        let helper =
            helper.unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
        Self { helper, channel }
    }

    /// What it said, within the strictest timeout of its own time: `None`
    /// where it ended without a word.
    fn said(&mut self) -> Option<String> {
        let mut bound = Bound::new(process_id(self.helper.pidfd()), Timeout::Answer);
        match heard(&self.channel, &mut self.helper, &mut bound) {
            Ok(()) => {}
            Err(Short::Ended { .. }) => return None,
            Err(short) => panic!("the probe said nothing: {}", atomos_error::said(&short)),
        }
        let mut said = [0; 256];
        let length = self.channel.recv(&mut said).expect("what it said");
        Some(String::from_utf8_lossy(&said[..length]).into_owned())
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

/// The probe run with `arguments` to its end: what it said, and how it
/// ended -- ended by the test once it said it, unless it ended first.
fn run(arguments: &[&str]) -> (Option<String>, ChildStatus) {
    let mut probe = Probe::start(arguments, None);
    let said = probe.said();
    probe.helper.end().expect("ended");
    (said, probe.ended())
}

/// Why a helper's answer stopped short of its last message.
#[derive(Debug, thiserror::Error)]
enum Short {
    /// The helper ended first, as `status` says, having used
    /// `processor_nanoseconds` of processor time on all its threads: its
    /// filter's end, its processor limit's (`SIGKILL`, soft and hard
    /// alike), or its own.
    #[error(
        "the helper ended ({status:?}) after {processor_nanoseconds} ns of processor time on all \
         its threads"
    )]
    Ended {
        status: ChildStatus,
        processor_nanoseconds: u64,
    },
    /// Its own time passed the strictest timeout without a word: it hangs
    /// (CONTRIBUTING.md §5d rule 35).
    #[error("the helper hangs: {0}")]
    Overran(Overrun),
    /// What came could not be received, or was no message.
    #[error("what came was unreadable: {0}")]
    Unreadable(String),
}

/// What came first: something to read on `channel`, or the end of `helper`,
/// within `bound` of the helper's own time (CONTRIBUTING.md §5d rule 35):
/// the clock less what any of its threads waited for a processor, so that
/// the work helper's first thread asleep on the bands of its resize counts
/// none of their wait. Its end is taken, and its processor time read before
/// it is reaped.
fn heard(channel: &UnixDatagram, helper: &mut Helper, bound: &mut Bound) -> Result<(), Short> {
    loop {
        let rest = Timespec::from(bound.rest().map_err(Short::Overran)?);
        let ended = {
            let pidfd = helper.pidfd();
            let mut waited = [
                PollFd::new(channel, PollFlags::IN),
                PollFd::new(&pidfd, PollFlags::IN),
            ];
            retry_on_intr(|| poll(&mut waited, Some(&rest))).expect("polled");
            // What it said before it ended is read before its end. A poll
            // looks at the channel before the pidfd, so a helper that sent
            // and ended between the two looks is found by a second look at
            // its channel, which holds all it sent once it has ended.
            let ended = !waited[1].revents().is_empty();
            if waited[0].revents().contains(PollFlags::IN) || (ended && readable_now(channel)) {
                return Ok(());
            }
            ended.then(|| all_threads_nanoseconds(pidfd))
        };
        // Its pidfd is readable once it ended -- and a child of this process,
        // as every helper is, is not reaped by anyone else -- so its status
        // is there.
        if let Some(processor_nanoseconds) = ended
            && let Some(status) = helper
                .wait_within(Duration::ZERO)
                .unwrap_or_else(|error| panic!("its end: {}", atomos_error::said(&error)))
        {
            return Err(Short::Ended {
                status,
                processor_nanoseconds,
            });
        }
    }
}

/// Whether `channel` has something to read now, without waiting.
fn readable_now(channel: &UnixDatagram) -> bool {
    let mut waited = [PollFd::new(channel, PollFlags::IN)];
    retry_on_intr(|| poll(&mut waited, Some(&Timespec::from(Duration::ZERO)))).expect("polled");
    waited[0].revents().contains(PollFlags::IN)
}

/// Why an answer stopped short, said: or that it did not.
fn said_short(short: Option<&Short>) -> String {
    short.map_or_else(
        || "its last message came".to_owned(),
        |short| atomos_error::said(short),
    )
}

/// The messages `channel` brings from `helper` in answer to one request,
/// the descriptors beside each counted: each waited for until it comes or
/// the helper ends, within the strictest timeout of the helper's own time
/// for the whole answer; and, where it stopped short, why.
fn answer_on(
    channel: &UnixDatagram,
    helper: &mut Helper,
) -> (Vec<(Message, usize)>, Option<Short>) {
    let mut bound = Bound::new(process_id(helper.pidfd()), Timeout::Answer);
    let mut messages = Vec::new();
    loop {
        if let Err(short) = heard(channel, helper, &mut bound) {
            return (messages, Some(short));
        }
        let mut buffer = vec![0; LONGEST_MESSAGE + 1];
        let received = match recvmsg(channel, &mut buffer, RecvFlags::empty()) {
            Ok(received) => received,
            Err(error) => {
                return (
                    messages,
                    Some(Short::Unreadable(atomos_error::said(&error))),
                );
            }
        };
        let message = match protocol::read(&buffer[..received.length]) {
            Ok(message) => message,
            Err(error) => {
                return (
                    messages,
                    Some(Short::Unreadable(atomos_error::said(&error))),
                );
            }
        };
        let last = !matches!(message, Message::Metadata(_));
        messages.push((message, received.descriptors.len()));
        if last {
            return (messages, None);
        }
    }
}

/// `request` sent on `channel` as the program sends one, a frame's memory
/// beside it: the memory, which holds the frame once it is answered.
fn requested(channel: &UnixDatagram, request: &[u8]) -> std::fs::File {
    let memory = frames::memory();
    frames::asked(channel, request, &[&memory]);
    memory
}

/// The person's other processes, as one of the test's own: `count`
/// descriptors sent on a socket of its own and left unread, in flight for
/// as long as the socket is held.
fn in_flight(count: usize) -> (UnixDatagram, UnixDatagram, Vec<std::fs::File>) {
    let (sender, receiver) = UnixDatagram::pair().expect("a pair");
    let files: Vec<std::fs::File> = (0..count).map(|_| frames::memory()).collect();
    let descriptors: Vec<BorrowedFd<'_>> = files.iter().map(|file| file.as_fd()).collect();
    sendmsg(&sender, b"held", &descriptors, SendFlags::NOSIGNAL).expect("in flight");
    (sender, receiver, files)
}

/// The descriptors the helper may open: one more in flight refuses its
/// sends of a descriptor.
fn descriptors_allowed() -> usize {
    usize::try_from(LIMITS.descriptors).expect("a count")
}

/// A test's directory.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// `bytes` written into `directory` as `name`, and opened.
fn written(directory: &Path, name: &str, bytes: &[u8]) -> (PathBuf, std::fs::File) {
    let path = directory.join(name);
    std::fs::write(&path, bytes).expect("the picture written");
    let file = std::fs::File::open(&path).expect("the picture opened");
    (path, file)
}

/// A picture of the reference work: what it is, its bytes and the requests
/// asked of it.
type Reference = (&'static str, Vec<u8>, Vec<Vec<u8>>);

/// The pictures of the reference work and the requests asked of each: a
/// JPEG with EXIF and a Display P3 profile, fitted and whole; a grey JPEG;
/// a sixteen-bit PNG of another profile, converted; a GIF and a request
/// that is none, refused.
fn reference() -> Vec<Reference> {
    let profile = |profile: &ColorProfile| profile.encode().expect("a profile");
    let jpeg = images::with_profile(
        &images::with_exif(&images::photo_jpeg(1600, 1200), &images::exif(6, "Camera")),
        &profile(&ColorProfile::new_display_p3()),
    );
    let rgb16: Vec<u8> = images::photo(64, 64)
        .iter()
        .flat_map(|&sample| [sample, 0x40])
        .collect();
    let png = images::png(
        64,
        64,
        images::RGB,
        16,
        &rgb16,
        &[(
            *b"iCCP",
            images::iccp(&profile(&ColorProfile::new_adobe_rgb())),
        )],
    );
    let fitted = |width, height| {
        Request::fitted(width, height, Colour::Native)
            .expect("a box")
            .bytes()
            .to_vec()
    };
    vec![
        (
            "a JPEG",
            jpeg,
            vec![
                fitted(400, 400),
                Request::whole(Colour::Into(Space::Srgb)).bytes().to_vec(),
            ],
        ),
        (
            "a grey JPEG",
            images::grey_jpeg(320, 240),
            vec![fitted(100, 100)],
        ),
        ("a PNG", png, vec![fitted(32, 32)]),
        (
            "a GIF",
            b"GIF89a\x01\x00\x01\x00".to_vec(),
            vec![fitted(32, 32), b"no request".to_vec()],
        ),
    ]
}

fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let directory = directory();
    let mut made = BTreeSet::new();
    for (what, bytes, requests) in reference() {
        let (_, picture) = written(directory.path(), "picture", &bytes);
        let (traced, channel) = started(
            &["traced", "work"],
            Some(&picture),
            &launch::environment(),
            None,
            trace::traced,
        );
        let mut traced = traced.map_err(|error| atomos_error::said(&error))?;
        for request in requests {
            let _memory = requested(&channel, &request);
            // Each answer whole: a work that ended would trace calls of its
            // end -- its exit among them -- that the list must never hold.
            let (answer, short) = answer_on(&channel, traced.helper());
            if let Some(short) = short {
                return Err(format!(
                    "{what}: the answer stopped short after {answer:?}: {}",
                    atomos_error::said(&short)
                )
                .into());
            }
        }
        let _ = traced.helper().end();
        let trace = traced
            .finish(Timeout::Answer.duration())
            .map_err(|error| atomos_error::said(&error))?;
        let after = trace
            .after_confinement()
            .map_err(|error| atomos_error::said(&error))?;
        if after.is_empty() || trace.numbers().len() <= after.len() {
            return Err(format!("{what}: no confinement in the trace").into());
        }
        made.extend(after);
    }
    let made: Vec<SystemCall> = made.into_iter().collect();
    let list = AllowList::read(atomos_picture_loader::SYSTEM_CALLS)
        .map_err(|error| atomos_error::said(&error))?;
    let comparison = list.compared(&made);
    if comparison.agrees() {
        return Ok(());
    }
    if atomos_testkit::golden::Mode::asked().blesses() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE);
        std::fs::write(&path, list.regenerated(&made).to_string()).expect("written");
        return Ok(());
    }
    Err(format!(
        "the helper's work made calls its list does not hold: {:?}; and the list holds calls \
         it no longer made: {:?}; ATOMOS_BLESS=1 writes {LIST_FILE} from the trace",
        comparison
            .new
            .iter()
            .map(|call| call.word())
            .collect::<Vec<_>>(),
        comparison
            .unused
            .iter()
            .map(|call| call.word())
            .collect::<Vec<_>>(),
    )
    .into())
}

fn landlock_refuses_the_helper_a_file_and_without_it_the_file_opens() -> Result<(), Failed> {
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

fn the_filter_ends_the_helper_at_a_path_opened_and_at_a_call_off_its_list() -> Result<(), Failed> {
    for layers in ["privileges,calls", "helper"] {
        for attack in ["open", "socket"] {
            let (said, ended) = run(&[layers, attack]);
            if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
                return Err(format!("{attack} under {layers}: {said:?}, {ended:?}").into());
            }
        }
        // The control of the end: under the same layers the probe reaches
        // its action and speaks, so that the end above is the call's.
        let (said, ended) = run(&[layers, "ready"]);
        if said.as_deref() != Some("ok") || ended != ChildStatus::Killed(Signal::KILL) {
            return Err(format!("the probe ready under {layers}: {said:?}, {ended:?}").into());
        }
    }
    // The controls: without the filter each call is made -- the file
    // refused by Landlock, which is no end; the socket made.
    let (said, ended) = run(&["limits,privileges,access", "open"]);
    if said.as_deref() != Some("refused 13") || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("a file opened without the filter: {said:?}, {ended:?}").into());
    }
    let (said, _) = run(&["limits,privileges", "socket"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("a socket made without the filter: {said:?}").into());
    }
    Ok(())
}

/// The status lines of the helpers this process runs, each by its process
/// ID, where they are exactly the helpers it `started`: a helper running that
/// is not among them, or one among them that runs no longer, fails.
///
/// The helpers are found by descent (CONTRIBUTING.md §5d rule 43): each of
/// this process's descendants whose name is the helper's -- its program's
/// name, cut to the kernel's fifteen bytes. Its program's path is not to be
/// read: a confined helper is no longer dumpable, and its `exe` link
/// refuses another process. One look is the answer, as each caller asks
/// only where a helper has answered it, so runs the helper's program, or
/// was ended and waited for, so is listed no more; a descendant that ends
/// between the listing and the reading of its status is none.
fn helpers_statuses(started: &BTreeSet<u32>) -> Result<BTreeMap<u32, String>, Discrepancy> {
    let running: BTreeMap<u32, String> = atomos_testkit::processes::descendants(std::process::id())
        .into_iter()
        .filter_map(|process| {
            let status = std::fs::read_to_string(format!("/proc/{process}/status")).ok()?;
            status
                .starts_with("Name:\tatomos-picture-\n")
                .then_some((process, status))
        })
        .collect();
    let found: BTreeSet<u32> = running.keys().copied().collect();
    if found != *started {
        return Err(Discrepancy::Differ {
            running: found,
            started: started.clone(),
        });
    }
    Ok(running)
}

/// Whether each of the helpers' `statuses` is its own process's -- its
/// `Pid` line the process ID it was read by -- and says the helper's
/// confinement: no new privileges, and a seccomp filter (decision 0139).
fn confined(statuses: &BTreeMap<u32, String>) -> Result<(), Failed> {
    for (process, status) in statuses {
        if !(status.contains(&format!("\nPid:\t{process}\n"))
            && status.contains("\nNoNewPrivs:\t1\n")
            && status.contains("\nSeccomp:\t2\n"))
        {
            return Err(format!("the status of helper {process}: {status:?}").into());
        }
    }
    Ok(())
}

/// Why the helpers this process runs are not exactly those it started.
#[derive(Debug, PartialEq, Eq)]
enum Discrepancy {
    /// The helpers running and those started, by process ID, differ.
    Differ {
        running: BTreeSet<u32>,
        started: BTreeSet<u32>,
    },
}

impl std::fmt::Display for Discrepancy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Differ { running, started } => write!(
                formatter,
                "the helpers running {running:?}, those started {started:?}"
            ),
        }
    }
}

fn the_helpers_found_are_exactly_those_started() -> Result<(), Failed> {
    let directory = directory();
    let (gif, _) = written(directory.path(), "picture.gif", b"GIF89a\x01\x00\x01\x00");
    let request = Request::fitted(32, 32, Colour::Native).expect("a box");
    // A helper past its start: its refusal of the GIF is said by the
    // helper's program.
    let refusing = || -> Result<Loader, Failed> {
        let mut loader =
            Loader::start(Path::new(HELPER), &gif).map_err(|error| atomos_error::said(&error))?;
        match loader.frame(request, Timeout::Answer.duration()) {
            Err(Error::Refused {
                refusal: Refusal::Unsupported,
            }) => Ok(loader),
            other => Err(format!("a GIF: {other:?}").into()),
        }
    };
    let first_loader = refusing()?;
    let second_loader = refusing()?;
    let first = process_id(first_loader.pidfd());
    let second = process_id(second_loader.pidfd());
    // The control: both found, as started, each its own and confined.
    confined(&helpers_statuses(&BTreeSet::from([first, second]))?)?;
    // Each breaker names as started what is not running: the comparison
    // refuses it with the two sets as they are.
    let differ = |started: &[u32], running: &[u32]| -> Result<(), Failed> {
        let started: BTreeSet<u32> = started.iter().copied().collect();
        let wanted = Discrepancy::Differ {
            running: running.iter().copied().collect(),
            started: started.clone(),
        };
        match helpers_statuses(&started) {
            Err(discrepancy) if discrepancy == wanted => Ok(()),
            other => Err(format!("{started:?} against {running:?} running: {other:?}").into()),
        }
    };
    // A helper running that the test did not start: here the second, not
    // named.
    differ(&[first], &[first, second])?;
    // A helper started that runs no longer: the second, ended; and as many
    // named as run, but another.
    second_loader
        .end()
        .map_err(|error| atomos_error::said(&error))?;
    differ(&[first, second], &[first])?;
    differ(&[second], &[first])?;
    // The control: the first found alone, as it runs alone.
    confined(&helpers_statuses(&BTreeSet::from([first]))?)?;
    Ok(())
}

fn a_jpeg_is_opened_through_the_loader_under_the_helpers_own_confinement() -> Result<(), Failed> {
    let directory = directory();
    let jpeg = images::with_exif(&images::photo_jpeg(1600, 1200), &images::exif(6, "Camera"));
    let (path, _) = written(directory.path(), "photo.jpg", &jpeg);
    let mut loader =
        Loader::start(Path::new(HELPER), &path).map_err(|error| atomos_error::said(&error))?;
    // The screen's box in the orientation the photo is shown in: portrait.
    let request = Request::fitted(300, 400, Colour::Native).expect("a box");
    let frame = loader
        .frame(request, Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    let header = *frame.header();
    if (header.width, header.height) != (400, 300)
        || header.format != Format::Jpeg
        || header.memory != MemoryFormat::R8g8b8
        || header.space != Space::Srgb
    {
        return Err(format!("the first frame: {header:?}").into());
    }
    if frame.record().orientation != Some(6) || frame.record().entries.is_empty() {
        return Err(format!("the record: {:?}", frame.record()).into());
    }
    let pixels = frame.pixels().map_err(|error| atomos_error::said(&error))?;
    if u64::try_from(pixels.len()).ok() != Some(header.length()) {
        return Err(format!("{} bytes of pixels for {header:?}", pixels.len()).into());
    }
    // The helper is confined: no new privileges, and a seccomp filter. It
    // is the one helper running, the loader's.
    let helper = process_id(loader.pidfd());
    confined(&helpers_statuses(&BTreeSet::from([helper]))?)?;
    // The whole photo follows on the same helper.
    let whole = loader
        .frame(Request::whole(Colour::Native), Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    if (whole.header().width, whole.header().height) != (1600, 1200) {
        return Err(format!("the whole frame: {:?}", whole.header()).into());
    }
    match loader.end() {
        Ok(ChildStatus::Killed(Signal::KILL)) => Ok(()),
        other => Err(format!("the helper ended: {other:?}").into()),
    }
}

/// The same bytes give the same frame whether the helper is handed the
/// file or a sealed copy of what the program read of it (decision 0247,
/// "The person's file in the helper"): a metamorphic relation, a PNG and
/// a JPEG each, fitted and whole.
fn a_picture_handed_as_a_sealed_copy_is_the_frame_its_file_gives() -> Result<(), Failed> {
    let directory = directory();
    let pictures = [
        ("photo.jpg", images::photo_jpeg(640, 480)),
        (
            "picture.png",
            images::png(
                64,
                48,
                images::RGBA,
                8,
                &images::photo(64, 48)
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .flat_map(|&[red, green, blue]| [red, green, blue, 0xc0])
                    .collect::<Vec<u8>>(),
                &[],
            ),
        ),
    ];
    for (name, bytes) in pictures {
        let (path, _) = written(directory.path(), name, &bytes);
        for request in [
            Request::fitted(32, 32, Colour::Into(Space::Srgb)).expect("a box"),
            Request::whole(Colour::Native),
        ] {
            let mut frames = Vec::new();
            for loader in [
                Loader::start(Path::new(HELPER), &path),
                Loader::start_copied(Path::new(HELPER), &bytes),
            ] {
                let mut loader = loader.map_err(|error| atomos_error::said(&error))?;
                let frame = loader
                    .frame(request, Timeout::Answer.duration())
                    .map_err(|error| atomos_error::said(&error))?;
                let pixels = frame.pixels().map_err(|error| atomos_error::said(&error))?;
                frames.push((*frame.header(), pixels));
            }
            if frames[0] != frames[1] {
                return Err(format!(
                    "{name}, {request:?}: the file's {:?}, the copy's {:?}",
                    frames[0].0, frames[1].0
                )
                .into());
            }
        }
    }
    Ok(())
}

/// The red of 2026-12-23 made on purpose (archreview-r37 R37-2): while the
/// person's other processes hold more descriptors in flight than the
/// helper may open -- a stage of tests passing hundreds at once did -- the
/// kernel refused the helper's send of the frame's memory
/// (`ETOOMANYREFS`), its work ended, and its exit, a call off its list,
/// ended it before it answered. The program makes the memory and sends it
/// under its own limit, so the frame comes.
fn a_frame_is_handed_over_while_the_person_has_more_descriptors_in_flight_than_the_helper_may_open()
-> Result<(), Failed> {
    let directory = directory();
    let jpeg = images::with_exif(&images::photo_jpeg(1600, 1200), &images::exif(6, "Camera"));
    let (path, _) = written(directory.path(), "photo.jpg", &jpeg);
    let held = in_flight(descriptors_allowed() + 1);
    let mut loader =
        Loader::start(Path::new(HELPER), &path).map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(300, 400, Colour::Native).expect("a box");
    let frame = loader
        .frame(request, Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    if (frame.header().width, frame.header().height) != (400, 300) {
        return Err(format!("the first frame: {:?}", frame.header()).into());
    }
    let whole = loader
        .frame(Request::whole(Colour::Native), Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    if (whole.header().width, whole.header().height) != (1600, 1200) {
        return Err(format!("the whole frame: {:?}", whole.header()).into());
    }
    drop(held);
    match loader.end() {
        Ok(ChildStatus::Killed(Signal::KILL)) => Ok(()),
        other => Err(format!("the helper ended: {other:?}").into()),
    }
}

/// Why the helper hands over no descriptor, and that it cannot: under its
/// limits a descriptor's send is refused while more are in flight than it
/// may open, as the kernel bounds a user's descriptors in flight by the
/// sender's `RLIMIT_NOFILE` -- without them the same send is made -- and
/// its own list ends it at the send. Nothing is asserted of a send under
/// its limits with none held: the count is the user's, over every process
/// of it on the machine.
fn the_helper_hands_over_no_descriptor_whose_send_depends_on_the_persons_other_processes()
-> Result<(), Failed> {
    let refused = format!("refused {}", Errno::TOOMANYREFS.raw_os_error());
    let held = in_flight(descriptors_allowed() + 1);
    let (said, _) = run(&["limits", "descriptor"]);
    if said.as_deref() != Some(refused.as_str()) {
        return Err(format!("a descriptor sent under the limits, more in flight: {said:?}").into());
    }
    // The control: the same send without the limits.
    let (said, _) = run(&["privileges", "descriptor"]);
    if said.as_deref() != Some("descriptor") {
        return Err(format!("a descriptor sent without the limits: {said:?}").into());
    }
    drop(held);
    let (said, ended) = run(&["helper", "descriptor"]);
    if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
        return Err(
            format!("a descriptor sent under the helper's list: {said:?}, {ended:?}").into(),
        );
    }
    Ok(())
}

/// `fcntl` is on the helper's list for the standard library's check, in a
/// build with debug assertions, that a descriptor it closes is open
/// (`F_GETFD`): under the helper's own layers it runs with that command,
/// and any other -- its status flags read, as a lock or a lease on the
/// person's file would be taken -- ends it. The control: without the
/// filter the same command runs.
fn the_filter_lets_fcntl_run_only_to_read_a_descriptors_own_flags() -> Result<(), Failed> {
    let (said, ended) = run(&["helper", "flags"]);
    if said.as_deref() != Some("flags") || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("F_GETFD under the helper's list: {said:?}, {ended:?}").into());
    }
    let (said, ended) = run(&["helper", "status"]);
    if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
        return Err(format!("F_GETFL under the helper's list: {said:?}, {ended:?}").into());
    }
    let (said, _) = run(&["limits,privileges,access", "status"]);
    if said.as_deref() != Some("status") {
        return Err(format!("F_GETFL without the filter: {said:?}").into());
    }
    Ok(())
}

fn the_loader_says_a_refusal_and_goes_on_and_refuses_what_it_cannot_hand_over() -> Result<(), Failed>
{
    let directory = directory();
    let (gif, _) = written(directory.path(), "picture.gif", b"GIF89a\x01\x00\x01\x00");
    let mut loader =
        Loader::start(Path::new(HELPER), &gif).map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(32, 32, Colour::Native).expect("a box");
    for _ in 0..2 {
        match loader.frame(request, Timeout::Answer.duration()) {
            Err(Error::Refused {
                refusal: Refusal::Unsupported,
            }) => {}
            other => return Err(format!("a GIF: {other:?}").into()),
        }
    }
    drop(loader);
    let failures = [
        Loader::start(Path::new(HELPER), directory.path()).map(drop),
        Loader::start(Path::new(HELPER), &directory.path().join("absent")).map(drop),
        Loader::start(Path::new("relative"), &gif).map(drop),
    ];
    match failures {
        [
            Err(Error::File(launch::Input::Special { .. })),
            Err(Error::File(launch::Input::Open { .. })),
            Err(Error::Start(_)),
        ] => Ok(()),
        other => Err(format!("the starts: {other:?}").into()),
    }
}

/// The probe's work ends as the helper's program ends it: its answer
/// cannot be sent -- the test's end of the channel takes nothing more --
/// so its work ends, it says why on its standard error, and its filter
/// ends it at its exit. Asserted: ended by `SIGSYS` within a tenth of the
/// strictest timeout ([`at_once`]), and the exact line of its cause. A
/// probe that waited on after its work ended was told as a helper that
/// hangs, the strictest timeout later and without a cause (picturehang,
/// 2026-12-24).
fn the_probe_ends_its_work_as_the_helper_s_program_does() -> Result<(), Failed> {
    let directory = directory();
    let (_, picture) = written(directory.path(), "photo.jpg", &images::photo_jpeg(64, 48));
    let (mut said, standard_error) = std::io::pipe().expect("a pipe");
    let mut probe = Probe::start_saying(
        &["helper", "work"],
        Some(&picture),
        Some(standard_error.as_fd()),
    );
    drop(standard_error);
    // Shut for reading before the request is sent: the helper's first
    // answer is refused (`EPIPE`), whenever it comes.
    probe
        .channel
        .shutdown(std::net::Shutdown::Read)
        .map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(32, 32, Colour::Native).expect("a box");
    let _memory = requested(&probe.channel, &request.bytes());
    let ended = probe.helper.wait_within(at_once());
    if !matches!(ended, Ok(Some(ChildStatus::Killed(Signal::SYS)))) {
        let _ = probe.helper.end();
        return Err(format!(
            "a probe whose answer could not be sent, within {:?}: {ended:?}",
            at_once()
        )
        .into());
    }
    drop(probe);
    let mut line = String::new();
    std::io::Read::read_to_string(&mut said, &mut line).expect("its standard error");
    let expected = format!(
        "<3>the decode helper's work ended: {}\n",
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

/// How soon a helper whose work ended is ended by its filter: a tenth of
/// the strictest timeout -- its end takes a line and a call, and a probe
/// that waits on reaches the whole timeout.
fn at_once() -> Duration {
    Timeout::Answer.duration() / 10
}

fn a_helper_whose_channel_fails_ends_its_work_and_is_ended_by_its_filter() -> Result<(), Failed> {
    let directory = directory();
    let (_, picture) = written(directory.path(), "picture.png", b"\x89PNG\r\n\x1a\n");
    // Its channel a file, not a socket: its first receive fails, its work
    // ends, it says why on its standard error -- a pipe of the test's --
    // and its exit is a call off its list.
    let (_, channel) = written(directory.path(), "channel", b"");
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let (mut said, standard_error) = std::io::pipe().expect("a pipe");
    let mut helper = Helper::start(&Program {
        path: Path::new(HELPER),
        arguments: &[],
        descriptors: &[
            (picture.as_fd(), 0),
            (channel.as_fd(), 1),
            (standard_error.as_fd(), 2),
        ],
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    drop(standard_error);
    let ended = helper.wait_within(Timeout::Answer.duration());
    if !matches!(ended, Ok(Some(ChildStatus::Killed(Signal::SYS)))) {
        let _ = helper.end();
        return Err(format!("a helper without a channel: {ended:?}").into());
    }
    let mut line = String::new();
    std::io::Read::read_to_string(&mut said, &mut line).expect("its standard error");
    let expected = format!(
        "<3>the decode helper's work ended: {}\n",
        std::io::Error::from(Errno::NOTSOCK)
    );
    if line == expected {
        Ok(())
    } else {
        Err(format!("a helper without a channel said {line:?}, not {expected:?}").into())
    }
}

fn a_helper_that_does_not_answer_or_ends_early_is_said_as_such() -> Result<(), Failed> {
    let directory = directory();
    let (picture, _) = written(directory.path(), "picture.png", b"\x89PNG\r\n\x1a\n");
    let script = |name: &str, body: &str| {
        let path = directory.path().join(name);
        atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
        path
    };
    let silent = script("silent", "exec sleep 60");
    let ending = script("ending", "exit 3");
    let request = Request::fitted(32, 32, Colour::Native).expect("a box");
    let mut loader =
        Loader::start(&silent, &picture).map_err(|error| atomos_error::said(&error))?;
    let started = Instant::now();
    match loader.frame(request, Duration::from_millis(200)) {
        Err(Error::Deadline { within }) if within == Duration::from_millis(200) => {}
        other => return Err(format!("a silent helper: {other:?}").into()),
    }
    if started.elapsed() >= Timeout::Answer.duration() {
        return Err("the deadline was not kept".into());
    }
    let mut loader =
        Loader::start(&ending, &picture).map_err(|error| atomos_error::said(&error))?;
    match loader.frame(request, Timeout::Answer.duration()) {
        Err(Error::Ended {
            status: ChildStatus::Exited(3),
        }) => Ok(()),
        other => Err(format!("an ending helper: {other:?}").into()),
    }
}

fn a_wait_for_an_answer_finds_a_hanging_helper_by_its_own_time_and_says_an_ended_one()
-> Result<(), Failed> {
    let request = Request::fitted(SCREEN.0, SCREEN.1, Colour::Native).expect("a box");
    // A helper that takes the request and says nothing: its own time grows
    // with the clock as it waits, and the wait ends once it reaches the
    // strictest timeout -- however long a busy machine kept it from a
    // processor, which only lengthens the wait.
    let mut silent = Probe::start(&["helper", "silent"], None);
    silent.channel.send(&request.bytes()).expect("the request");
    match answer_on(&silent.channel, &mut silent.helper) {
        (messages, Some(Short::Overran(overrun)))
            if messages.is_empty() && overrun.own() >= Timeout::Answer.duration() => {}
        other => return Err(format!("a helper that hangs: {other:?}").into()),
    }
    // A helper its filter ends before it answers: its end is the answer's,
    // said at once, its status and its processor time with it.
    let mut ending = Probe::start(&["helper", "socket"], None);
    match answer_on(&ending.channel, &mut ending.helper) {
        (
            messages,
            Some(Short::Ended {
                status: ChildStatus::Killed(Signal::SYS),
                ..
            }),
        ) if messages.is_empty() => Ok(()),
        other => Err(format!("a helper ended before its answer: {other:?}").into()),
    }
}

/// The 24-megapixel photo of the budget, made once.
fn photo() -> &'static [u8] {
    static PHOTO: OnceLock<Vec<u8>> = OnceLock::new();
    PHOTO.get_or_init(|| images::photo_jpeg(6000, 4000))
}

/// The processor time, in nanoseconds, the process of `pidfd` has used:
/// the scheduler's exact count, the first field of `/proc/<pid>/schedstat`,
/// its process ID read from the pidfd's own entry in this process's
/// `fdinfo`.
///
/// The entry is the process's first thread's, the one that decodes and
/// filters the first band of the frame's rows; the threads of the other
/// bands are counted in [`all_threads_nanoseconds`].
fn processor_nanoseconds(pidfd: BorrowedFd<'_>) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{}/schedstat", process_id(pidfd)))
        .expect("its schedstat");
    stat.split_whitespace()
        .next()
        .and_then(|nanoseconds| nanoseconds.parse().ok())
        .expect("its processor time")
}

/// The process ID of `pidfd`, read from its entry in this process's
/// `fdinfo`.
fn process_id(pidfd: BorrowedFd<'_>) -> u32 {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .expect("the pidfd's information");
    info.lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse().ok())
        .expect("a process ID")
}

/// The processor time, in nanoseconds, every thread of the process of
/// `pidfd` has used, those ended included: the user and system time of
/// `/proc/<pid>/stat`, in the kernel's ticks of 10 ms (`USER_HZ`, 100 on
/// x86-64), so to the nearest ten milliseconds.
fn all_threads_nanoseconds(pidfd: BorrowedFd<'_>) -> u64 {
    let stat =
        std::fs::read_to_string(format!("/proc/{}/stat", process_id(pidfd))).expect("its stat");
    // The fields after the command's name, which ends at the last ')':
    // the state is the first, user and system time the 12th and 13th.
    let after = &stat[stat.rfind(')').expect("its name") + 1..];
    let ticks: u64 = after
        .split_whitespace()
        .skip(11)
        .take(2)
        .map(|ticks| ticks.parse::<u64>().expect("ticks"))
        .sum();
    ticks * 10_000_000
}

/// One first frame of the 24-megapixel photo for a screen, by a helper of
/// this binary under the helper's own confinement: its processor time in
/// nanoseconds, from its start to its frame handed over, the time until
/// the frame's header was read here, and the processor time of all its
/// threads.
fn first_frame(path: &Path) -> (u64, Duration, u64) {
    let (nanoseconds, took, all, _) = first_frame_in(path, &launch::environment());
    (nanoseconds, took, all)
}

/// [`first_frame`] of a helper started in `environment`, and the most
/// address space the helper had mapped (`VmPeak`), in bytes.
fn first_frame_in(path: &Path, environment: &[OsString]) -> (u64, Duration, u64, u64) {
    // Its own opening of the file: a descriptor shared with an earlier
    // helper would begin where that one's reading ended.
    let picture = std::fs::File::open(path).expect("the photo");
    let started = Instant::now();
    let mut probe = Probe::start_in(&["helper", "work"], Some(&picture), environment);
    let request = Request::fitted(SCREEN.0, SCREEN.1, Colour::Native).expect("a box");
    let _memory = requested(&probe.channel, &request.bytes());
    let (answer, short) = answer_on(&probe.channel, &mut probe.helper);
    let took = started.elapsed();
    assert!(
        matches!(answer.as_slice(), [(Message::Metadata(_), 0), (Message::Frame(header), 0)]
            if (header.width, header.height) == (2400, 1600)),
        "the first frame: {answer:?}, after {took:?}; {}",
        said_short(short.as_ref())
    );
    let nanoseconds = processor_nanoseconds(probe.helper.pidfd());
    let all = all_threads_nanoseconds(probe.helper.pidfd());
    let peak = peak_address_space(probe.helper.pidfd());
    drop(probe);
    (nanoseconds, took, all, peak)
}

/// The most address space the process of `pidfd` had mapped, in bytes:
/// its `VmPeak`.
fn peak_address_space(pidfd: BorrowedFd<'_>) -> u64 {
    let status =
        std::fs::read_to_string(format!("/proc/{}/status", process_id(pidfd))).expect("its status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmPeak:"))
        .and_then(|value| value.trim().strip_suffix(" kB")?.parse::<u64>().ok())
        .map(|kib| kib << 10)
        .expect("its peak")
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_first_frame_of_a_24_megapixel_jpeg_is_within_its_budget() -> Result<(), Failed> {
    // Built for coverage, the helper counts every region it runs through:
    // what its time measures there is the counting, so the budget is a
    // trial judged in every other build and ignored there
    // (atomos_testkit::budget). Its decodes are not made there either:
    // counted, they only use up the helper's processor time, which its
    // limit holds in every build.
    let since = busy_ticks();
    let directory = directory();
    let (picture, _) = written(directory.path(), "photo.jpg", photo());
    let cores = cores();
    let runs = budget_runs(&picture, &cores, None, since);
    let note =
        judged(&runs, Machine::Shared).map_err(|why| format!("{why}: {}", said_runs(&runs)))?;
    println!("{note}: {}", said_runs(&runs));
    // What decides whether a run had its core to itself: the same runs,
    // each held to a processor another thread of whose core a neighbour
    // keeps busy decoding, are none of them alone, and the absolute budget
    // is not judged on them. A machine whose cores have one thread each
    // has no such neighbour, and every run is alone.
    let Some((held, neighbour)) = cores.iter().find_map(|(processor, others)| {
        others
            .iter()
            .find(|other| cores.iter().any(|(allowed, _)| allowed == *other))
            .map(|other| (*processor, *other))
    }) else {
        return if runs.iter().all(|run| run.alone) {
            Ok(())
        } else {
            Err(format!(
                "a run on a core of one thread was not alone: {}",
                said_runs(&runs)
            )
            .into())
        };
    };
    let beside = beside_a_neighbour(neighbour, || {
        budget_runs(&picture, &cores, Some(held), busy_ticks())
    });
    match judged(&beside, Machine::Shared) {
        Ok(note) if note.starts_with("absolute budget not judged: 0 of") => {
            println!(
                "held to processor {held}, processor {neighbour} decoding beside it: {note}: {}",
                said_runs(&beside)
            );
            Ok(())
        }
        other => Err(format!(
            "the runs held to processor {held}, processor {neighbour} decoding beside it: \
             {other:?}: {}",
            said_runs(&beside)
        )
        .into()),
    }
}

/// One run of the budget, held to one processor: the processor time of the
/// helper's first frame, in nanoseconds, that of the same decode and resize
/// in this process beside it, and whether the helper had its core to
/// itself -- the other hardware threads of the core ran nothing the kernel
/// counted while it made its frame.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// The helper's first thread's processor time.
    helper: u64,
    /// The decode and resize's, in the thread that measured the run.
    reference: u64,
    /// Whether the core's other hardware threads were idle meanwhile.
    alone: bool,
}

/// The runs the budget is judged by, each held to one processor of
/// `cores`: to `held` where it is given, or else to the one whose core was
/// the least busy in the run before -- its other hardware threads first.
/// Runs are taken until [`BUDGET_RUNS`] of them were alone on their core, or
/// until so many can no longer be among [`MOST_BUDGET_RUNS`].
///
/// A processor's time is its core's: the core's other hardware thread, busy
/// with arithmetic, takes about a third more of the same work. On
/// `atomos-build2` on
/// 2026-12-25, held to four processors, the first frame took 142 to 144 ms
/// at the median of nine with their other threads busy, and 108 to 116
/// with them idle, whether or not eight other processors of the same cache
/// or sixteen of another were busy; held to one, 138 to 145 against 105 to
/// 107 on `atomos-build13`, its overhead 109 to 121 throughout. The
/// machine's load does not show it: the load of the last minute lags and is
/// the whole machine's, and a test at a load of 0.07 per processor took 159
/// ms at the median (`atomos-build8`, 2026-12-24). So each run is held to
/// one processor -- the helper inherits the hold, its threads and the
/// reference's with it -- and the kernel's count of every processor's busy
/// time (`/proc/stat`) says whether the core's other threads ran anything
/// while the helper made its frame. With its core's other threads idle a
/// run is still slowed by work on other cores, through the cache and memory
/// all share -- the helper more than the reference, as it fills fresh memory
/// each time: 107 ms at the median of 186 such runs on a quiet
/// `atomos-build2`, and 125 to 157 in stretches of a few seconds beside
/// other work, its overhead with it -- which no count the kernel keeps per
/// processor shows; the machines expose no counter of instructions. So the
/// absolute budget is judged by the least time of the runs alone
/// ([`judged`]). The first run's processor is chosen by the processors'
/// busy time `since` the count given.
fn budget_runs(
    picture: &Path,
    cores: &[(usize, Vec<usize>)],
    held: Option<usize>,
    since: BTreeMap<usize, u64>,
) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    let mut before = since;
    loop {
        let alone = runs.iter().filter(|run| run.alone).count();
        if alone >= BUDGET_RUNS || MOST_BUDGET_RUNS - runs.len() < BUDGET_RUNS - alone {
            return runs;
        }
        let now = busy_ticks();
        let busy = |processor: &usize| {
            now.get(processor)
                .copied()
                .unwrap_or_default()
                .saturating_sub(before.get(processor).copied().unwrap_or_default())
        };
        let processor = held.unwrap_or_else(|| {
            cores
                .iter()
                .min_by_key(|(processor, others)| {
                    (others.iter().map(busy).sum::<u64>(), busy(processor))
                })
                .map(|(processor, _)| *processor)
                .expect("a processor this test may run on")
        });
        let others = cores
            .iter()
            .find(|(each, _)| *each == processor)
            .map_or(&[][..], |(_, others)| others.as_slice());
        before = now;
        runs.push(run_held_to(processor, others, picture));
    }
}

/// One run of the budget in a thread of its own held to `processor`, so
/// that no other test is held there: the helper's first frame of `picture`,
/// whether `others`, the other hardware threads of its core, stayed idle
/// meanwhile, and the same decode and resize in that thread.
fn run_held_to(processor: usize, others: &[usize], picture: &Path) -> Run {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                hold_to(processor);
                let before = busy_ticks();
                let helper = first_frame(picture).0;
                let after = busy_ticks();
                let started = thread_nanoseconds();
                let decoded = decode::decode(Format::Jpeg, photo(), Some(SCREEN)).expect("decoded");
                resized(decoded.raster, 2400, 1600).expect("resized");
                let reference = thread_nanoseconds() - started;
                Run {
                    helper,
                    reference,
                    alone: others
                        .iter()
                        .all(|other| after.get(other) == before.get(other)),
                }
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// What `measured` returned while a neighbour, held to `processor`, decoded
/// the photo again and again.
fn beside_a_neighbour<T>(processor: usize, measured: impl FnOnce() -> T) -> T {
    let stop = AtomicBool::new(false);
    let started = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            hold_to(processor);
            started.wait();
            while !stop.load(Ordering::Acquire) {
                decode::decode(Format::Jpeg, photo(), Some(SCREEN)).expect("decoded");
            }
        });
        started.wait();
        let value = measured();
        stop.store(true, Ordering::Release);
        value
    })
}

/// This thread held to `processor`, and every thread and process it starts
/// with it.
fn hold_to(processor: usize) {
    let thread = atomos_syscall::thread::gettid().expect("this thread");
    sched_setaffinity(thread, &[processor]).expect("held to its processor");
}

/// The processors this thread may run on, each with the other hardware
/// threads of its core, as the kernel lists them -- none for a core of one
/// thread.
fn cores() -> Vec<(usize, Vec<usize>)> {
    let thread = atomos_syscall::thread::gettid().expect("this thread");
    sched_getaffinity(thread)
        .expect("the processors this thread may run on")
        .into_iter()
        .map(|processor| {
            let siblings = std::fs::read_to_string(format!(
                "/sys/devices/system/cpu/cpu{processor}/topology/thread_siblings_list"
            ))
            .expect("the threads of its core");
            let others = siblings
                .trim()
                .split(',')
                .flat_map(|range| {
                    let (first, last) = range.split_once('-').unwrap_or((range, range));
                    let number = |text: &str| text.parse::<usize>().expect("a processor's number");
                    number(first)..=number(last)
                })
                .filter(|other| *other != processor)
                .collect();
            (processor, others)
        })
        .collect()
}

/// The time each processor has been busy, by its number, in the kernel's
/// ticks: its line of `/proc/stat`, its user, nice, system, interrupt,
/// soft interrupt and stolen time -- all but its idle time and its wait for
/// input and output.
fn busy_ticks() -> BTreeMap<usize, u64> {
    std::fs::read_to_string("/proc/stat")
        .expect("the processors' times")
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let processor = fields.next()?.strip_prefix("cpu")?.parse().ok()?;
            let ticks: Vec<u64> = fields
                .map(|field| field.parse().expect("a count of ticks"))
                .collect();
            Some((
                processor,
                [0, 1, 2, 5, 6, 7].iter().map(|at| ticks[*at]).sum(),
            ))
        })
        .collect()
}

/// `runs` said one by one, in the order they were taken: the helper's
/// time, its hundredths of the reference's, and whether it was alone.
fn said_runs(runs: &[Run]) -> String {
    let said: Vec<String> = runs
        .iter()
        .map(|run| {
            format!(
                "{} ns {} hundredths {}",
                run.helper,
                overhead(run),
                if run.alone { "alone" } else { "shared" }
            )
        })
        .collect();
    format!("the runs: [{}]", said.join(", "))
}

/// A run's helper time in hundredths of its reference's.
fn overhead(run: &Run) -> u64 {
    run.helper * 100 / run.reference.max(1)
}

/// Where a budget's runs were taken, which decides what too few runs alone
/// on their core mean (§5d rule 45).
///
/// An accepted departure (roadmap M4.238, review of 2026-12-27): the gate
/// judges as [`Machine::Shared`] and leaves the absolute budget unjudged
/// where too few runs had their core alone; only rule 45's hand-run
/// measurement judges as [`Machine::Reserved`]. No stage runs on a machine
/// reserved for a measurement, so a variable that says one does would name
/// what does not exist; and no measure of the helper's own time stands in
/// for a run alone -- its time less its waits for a processor counts the
/// run queue, not the slowdown a busy thread on the same core's other
/// hardware thread (SMT) makes, which is what "alone" guards against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Machine {
    /// A machine shared with other work, as every gate's is: a run that
    /// gave too few runs alone leaves the absolute budget unjudged, and
    /// says so and on how many.
    Shared,
    /// A quiet machine reserved for the measurement, where a person runs it
    /// by its name ([`the_first_frame_measured`], rule 45's measurement):
    /// too few runs alone fail it, as nothing else is at work there.
    Reserved,
}

/// The budget's verdict on `runs`: what was judged, or why it fails. The
/// overhead -- the helper's time in hundredths of the decode and resize
/// beside it, which a busy machine slows alike -- is judged at the median
/// of every run. The absolute budget is judged by the least time of the
/// runs alone on their core, where there are [`BUDGET_RUNS`] of them: what
/// the machine's other work does to the helper's processor time -- its
/// core's other thread, the cache and memory all processors share, their
/// clock -- only adds to it, so the least of the runs is the work's own
/// cost, which a slower helper raises in every run; a neighbour that slowed
/// every run alone is said as over. A test on a machine that gave fewer
/// runs alone says that it was not judged, and on how many -- its number is
/// judged by the runs that had them. On a machine reserved for the budget
/// ([`Machine::Reserved`]) a test that gave fewer fails.
fn judged(runs: &[Run], machine: Machine) -> Result<String, String> {
    let mut overheads: Vec<u64> = runs.iter().map(overhead).collect();
    overheads.sort_unstable();
    let overhead = overheads[overheads.len() / 2];
    if overhead > OVERHEAD_PERCENT {
        return Err(format!(
            "the first frame took {overhead} hundredths of the decode and resize beside it at the \
             median of {} runs, over the bound of {OVERHEAD_PERCENT}",
            runs.len()
        ));
    }
    let alone: Vec<u64> = runs
        .iter()
        .filter(|run| run.alone)
        .map(|run| run.helper)
        .collect();
    if alone.len() < BUDGET_RUNS && machine == Machine::Reserved {
        return Err(format!(
            "absolute budget not judged on a machine reserved for it: {} of {} runs had their \
             core to themselves, fewer than {BUDGET_RUNS}",
            alone.len(),
            runs.len()
        ));
    }
    if alone.len() < BUDGET_RUNS {
        return Ok(format!(
            "absolute budget not judged: {} of {} runs had their core to themselves, fewer than \
             {BUDGET_RUNS}; its overhead, {overhead} hundredths, is within {OVERHEAD_PERCENT}",
            alone.len(),
            runs.len()
        ));
    }
    let least = alone.iter().copied().min().unwrap_or_default();
    if least > BUDGET_NANOSECONDS {
        return Err(format!(
            "the first frame took at least {least} ns of processor time in {} runs alone on \
             their core, over the budget of {BUDGET_NANOSECONDS} ns",
            alone.len()
        ));
    }
    Ok(format!(
        "absolute budget judged on {} of {} runs, those alone on their core: the first frame \
         took at least {least} ns, within {BUDGET_NANOSECONDS} ns; its overhead, {overhead} \
         hundredths, within {OVERHEAD_PERCENT}",
        alone.len(),
        runs.len()
    ))
}

fn the_budget_says_whether_it_judged_its_absolute_number() -> Result<(), Failed> {
    let run = |helper: u64, overhead: u64, alone: bool| Run {
        helper,
        reference: helper * 100 / overhead,
        alone,
    };
    let within = run(BUDGET_NANOSECONDS, OVERHEAD_PERCENT, true);
    let over = run(BUDGET_NANOSECONDS + 100, OVERHEAD_PERCENT, true);
    let shared = run(2 * BUDGET_NANOSECONDS, OVERHEAD_PERCENT, false);
    let slowed = run(2 * BUDGET_NANOSECONDS, OVERHEAD_PERCENT, true);
    // Runs on a shared core, however slow, do not decide the absolute
    // budget, and nine alone decide it by the least of them, as the
    // machine's other work only adds time: here eight a neighbour slowed
    // through the cache or the memory all processors share, and one within.
    let mut runs = vec![shared; MOST_BUDGET_RUNS - BUDGET_RUNS];
    runs.extend([slowed; BUDGET_RUNS - 1]);
    runs.push(within);
    let judged_alone = judged(&runs, Machine::Shared)?;
    if !judged_alone.starts_with(&format!(
        "absolute budget judged on {BUDGET_RUNS} of {MOST_BUDGET_RUNS} runs"
    )) {
        return Err(format!("nine runs alone: {judged_alone}").into());
    }
    // Eight alone are too few to judge it.
    let few = judged(&runs[..runs.len() - 1], Machine::Shared)?;
    if !few.starts_with(&format!(
        "absolute budget not judged: {} of {} runs",
        BUDGET_RUNS - 1,
        MOST_BUDGET_RUNS - 1
    )) {
        return Err(format!("eight runs alone: {few}").into());
    }
    // On a machine reserved for the budget, too few runs alone fail.
    match judged(&runs[..runs.len() - 1], Machine::Reserved) {
        Err(why) if why.starts_with("absolute budget not judged on a machine reserved for it") => {}
        other => return Err(format!("eight runs alone, reserved: {other:?}").into()),
    }
    match (
        judged(&[over; BUDGET_RUNS], Machine::Shared),
        judged(
            &[run(BUDGET_NANOSECONDS, OVERHEAD_PERCENT + 1, false); BUDGET_RUNS],
            Machine::Shared,
        ),
    ) {
        (Err(budget), Err(overhead))
            if budget.contains("over the budget") && overhead.contains("over the bound") =>
        {
            Ok(())
        }
        other => Err(format!("the failures: {other:?}").into()),
    }
}

/// The processor time this thread has used, in nanoseconds: the first
/// field of its `schedstat`.
fn thread_nanoseconds() -> u64 {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").expect("this schedstat");
    stat.split_whitespace()
        .next()
        .and_then(|nanoseconds| nanoseconds.parse().ok())
        .expect("this thread's processor time")
}

/// The machine's load of the last minute, per processor.
fn load_per_processor() -> f64 {
    let load: f64 = std::fs::read_to_string("/proc/loadavg")
        .expect("the load")
        .split_whitespace()
        .next()
        .and_then(|load| load.parse().ok())
        .expect("the last minute's load");
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    load / f64::from(u32::try_from(processors).unwrap_or(u32::MAX))
}

/// The first frame measured, run by hand by its name on a quiet machine
/// reserved for it (§5d rule 45; the gates' machines are shared): the
/// absolute budget judged there as [`Machine::Reserved`], then the times,
/// the parts, the frame's accuracy and the arenas said.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_first_frame_measured() -> Result<(), Failed> {
    let since = busy_ticks();
    let directory = directory();
    let (picture, _) = written(directory.path(), "photo.jpg", photo());
    // On the quiet machine this is run on by hand, the absolute budget is
    // judged and too few runs alone on their core fail it (rule 45).
    let runs = budget_runs(&picture, &cores(), None, since);
    let note =
        judged(&runs, Machine::Reserved).map_err(|why| format!("{why}: {}", said_runs(&runs)))?;
    println!("{note}: {}", said_runs(&runs));
    println!("photo: 6000 by 4000, {} bytes", photo().len());
    let runs = 31;
    let mut processor = Vec::new();
    let mut wall = Vec::new();
    let mut all = Vec::new();
    for _ in 0..runs {
        let (nanoseconds, took, threads) = first_frame(&picture);
        processor.push(nanoseconds);
        wall.push(took.as_nanos());
        all.push(threads);
    }
    processor.sort_unstable();
    wall.sort_unstable();
    all.sort_unstable();
    let at = |times: &[u64], share: usize| times[(times.len() * share / 100).min(times.len() - 1)];
    let wall_at = |share: usize| wall[(wall.len() * share / 100).min(wall.len() - 1)];
    println!(
        "first frame for {}x{}: processor p50 {} p95 {} max {} ns; to its header p50 {} p95 {} \
         ns; all its threads p50 {} p95 {} ns; load {:.2} per processor",
        SCREEN.0,
        SCREEN.1,
        at(&processor, 50),
        at(&processor, 95),
        processor[runs - 1],
        wall_at(50),
        wall_at(95),
        at(&all, 50),
        at(&all, 95),
        load_per_processor(),
    );
    the_parts_measured();
    the_frame_s_accuracy_measured();
    the_arenas_measured();
    Ok(())
}

/// The helper's peak address space and processor time for the first
/// frame of the photo, started in the launcher's environment -- glibc's
/// arenas bounded to one -- and in it without the bound: the medians of
/// eleven runs each (measurement 0362).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_arenas_measured() {
    let directory = directory();
    let (picture, _) = written(directory.path(), "photo.jpg", photo());
    let bounded = launch::environment();
    let unbounded: Vec<OsString> = bounded
        .iter()
        .filter(|variable| !variable.as_encoded_bytes().starts_with(b"GLIBC_TUNABLES="))
        .cloned()
        .collect();
    for (name, environment) in [("bounded", &bounded), ("unbounded", &unbounded)] {
        let mut peaks = Vec::new();
        let mut processor = Vec::new();
        for _ in 0..11 {
            let (nanoseconds, _, _, peak) = first_frame_in(&picture, environment);
            peaks.push(peak);
            processor.push(nanoseconds);
        }
        peaks.sort_unstable();
        processor.sort_unstable();
        println!(
            "arenas {name}: the helper's peak address space p50 {} MiB (least {}, most {}); \
             processor p50 {} ns; load {:.2} per processor",
            peaks[5] >> 20,
            peaks[0] >> 20,
            peaks[10] >> 20,
            processor[5],
            load_per_processor(),
        );
    }
}

/// The median of fifteen runs of `body`, in nanoseconds of the clock, each
/// handed what `made` makes for it outside the time.
fn median_of_fifteen<T>(made: &dyn Fn() -> T, body: &dyn Fn(T)) -> u128 {
    let mut times: Vec<u128> = (0..15)
        .map(|_| {
            let input = made();
            let started = Instant::now();
            body(input);
            started.elapsed().as_nanos()
        })
        .collect();
    times.sort_unstable();
    times[7]
}

/// The helper's work in parts, in this process: the decode at the scale
/// the frame takes -- a half of the photo -- and whole; the linear resize
/// to the frame from each; the metadata read; the whole answer, in the
/// photo's own space and in Display P3; and the frame written into its
/// memory. The medians of fifteen.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_parts_measured() {
    let scaled = decode::decode(Format::Jpeg, photo(), Some(SCREEN)).expect("decoded");
    assert_eq!((scaled.raster.width, scaled.raster.height), (3000, 2000));
    let whole = decode::decode(Format::Jpeg, photo(), None).expect("decoded");
    let nothing = || ();
    let decode_scaled = median_of_fifteen(&nothing, &|()| {
        decode::decode(Format::Jpeg, photo(), Some(SCREEN)).expect("decoded");
    });
    let decode_whole = median_of_fifteen(&nothing, &|()| {
        decode::decode(Format::Jpeg, photo(), None).expect("decoded");
    });
    let resize_scaled = median_of_fifteen(&|| scaled.raster.clone(), &|raster| {
        resized(raster, 2400, 1600).expect("resized");
    });
    let resize_whole = median_of_fifteen(&|| whole.raster.clone(), &|raster| {
        resized(raster, 2400, 1600).expect("resized");
    });
    println!(
        "decode at a half: {decode_scaled} ns; whole: {decode_whole} ns; linear resize from the \
         half: {resize_scaled} ns; from the whole: {resize_whole} ns"
    );
    let native = Request::fitted(SCREEN.0, SCREEN.1, Colour::Native).expect("a box");
    let wide = Request::fitted(SCREEN.0, SCREEN.1, Colour::Into(Space::DisplayP3)).expect("a box");
    let read = median_of_fifteen(&nothing, &|()| {
        assert!(atomos_metadata::read(photo()).is_ok());
    });
    let answered = median_of_fifteen(&nothing, &|()| {
        assert_eq!(
            answer(photo(), native).expect("answered").header.width,
            2400
        );
    });
    let answered_wide = median_of_fifteen(&nothing, &|()| {
        assert_eq!(answer(photo(), wide).expect("answered").header.width, 2400);
    });
    let frame = vec![0x55; 2400 * 1600 * 3];
    let written = median_of_fifteen(&frames::memory, &|memory| {
        memory::written(&memory, &frame).expect("written");
    });
    println!(
        "metadata read: {read} ns; answer: {answered} ns; answer in Display P3: {answered_wide} \
         ns; frame written into its memory: {written} ns"
    );
}

/// How far the frame the helper makes lies from the reference -- the
/// picture decoded whole and resized in linear light alone -- in CIEDE2000:
/// for the photo, and for its worst case, columns of black and white one
/// pixel wide, whose light the reduced inverse DCT averages as code values.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_frame_s_accuracy_measured() {
    let mut columns = Vec::with_capacity(4800 * 3200 * 3);
    for _ in 0..3200 {
        for x in 0..4800 {
            columns.extend([if x % 2 == 0 { 0 } else { 255 }; 3]);
        }
    }
    let columns = images::jpeg(4800, 3200, &columns, false, 90);
    let request = Request::fitted(SCREEN.0, SCREEN.1, Colour::Native).expect("a box");
    for (name, picture) in [("the photo", photo()), ("the columns", columns.as_slice())] {
        let made = answer(picture, request).expect("answered");
        let (width, height) = (made.header.width, made.header.height);
        let whole = decode::decode(Format::Jpeg, picture, None).expect("decoded");
        let reference = resized(whole.raster, width, height).expect("resized");
        let (mean, largest) = difference::differences(&reference.pixels, &made.pixels);
        println!(
            "{name}, {width} by {height}: CIEDE2000 from the whole decode resized in linear \
             light, mean {mean:.3}, largest {largest:.3}"
        );
    }
}
