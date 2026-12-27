// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper confined: its list of system calls, the trace of its
//! reference work; what its confinement refuses (decision 0139, rules
//! R22.52); a JPEG opened through the program's side under the helper's own
//! confinement, end to end; and the first frame's processor time against
//! its budget (rule R22.7, measurement 0173).
//!
//! The helper of the trace, the breakers and the budget is this binary
//! itself, started as the probe: its `main` takes its descriptors as the
//! helper does, lays the layers it is told -- the helper's own
//! (`atomos_picture_loader::confine`), the same with a list of every call
//! for the trace, or some of them -- and then does the helper's work
//! (`atomos_picture_loader::serve`) or an attack, says what came of it on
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

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use atomos_confinement::launch::{self, Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, forbid_privileges, limit_resources, restrict_access, restrict_system_calls,
};
use atomos_confinement::system_calls::{AllowList, Entry, REFUSED};
use atomos_confinement::trace;
use atomos_image_viewer_model::metadata;
use atomos_picture::client::{Error, Loader};
use atomos_picture::protocol::{
    self, Colour, Format, LONGEST_MESSAGE, MemoryFormat, Message, Refusal, Request, Space,
};
use atomos_picture_loader::decode;
use atomos_picture_loader::{LIMITS, answer, given, memory, resize, serve, system_calls};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{RecvFlags, recvmsg};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::Signal;
use atomos_testkit::budget::held::{self, Count, Held, Measure};
use atomos_testkit::budget::{self, Absolute, Statistic};
use atomos_testkit::run::{Bound, Overrun};
use atomos_testkit::timeout::Timeout;
use libtest_mimic::{Arguments, Failed, Trial};
use moxcms::ColorProfile;

use common::{difference, images};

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
/// without link-time optimisation. The time is the helper's first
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

/// The first frame's absolute budget, judged as every absolute budget is
/// (`atomos_testkit::budget`, §5d rule 45): by the least of nine runs alone
/// on their core, of 27 at the most -- three for each it judges, so that a
/// machine whose cores are shared two runs in three still gives nine alone
/// -- and strictly on a machine reserved for the budgets.
const FIRST_FRAME: Absolute = Absolute {
    test: "the_first_frame_of_a_24_megapixel_jpeg_is_within_its_budget",
    what: "the first frame",
    limit: Duration::from_nanos(BUDGET_NANOSECONDS),
    statistic: Statistic::Least,
    count: Count { alone: 9, most: 27 },
};

/// The most the helper's first frame may take, in hundredths of the
/// processor time the same decode and resize take in the test's own
/// process beside it: what the helper adds -- its start, confinement,
/// metadata and handing over -- held in every run, as a busy machine slows
/// both alike. Measured at 114 to 117 built as an image ships it and 114
/// in a test build, quiet; the reference is its first thread's alike.
const OVERHEAD_PERCENT: u64 = 160;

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
            "the_loader_says_a_refusal_and_goes_on_and_refuses_what_it_cannot_hand_over",
            the_loader_says_a_refusal_and_goes_on_and_refuses_what_it_cannot_hand_over,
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
        Trial::test("the_first_frame_measured", || {
            the_first_frame_measured();
            Ok(())
        })
        .with_ignored_flag(true),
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
/// do: `work` (the helper's), `ready` (say so), `silent` (nothing, as a
/// helper that hangs), `open` (a file) or `socket` (a call off the list).
/// Never returns: it waits on its channel until it is ended.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    let Ok(mut given) = given() else {
        std::process::exit(90)
    };
    let said = match lay(argument(0)) {
        Err(error) => Some(format!("layer {}", atomos_error::said(&error))),
        Ok(()) => match argument(1) {
            "work" => {
                serve(&mut given.image, &given.channel);
                None
            }
            "ready" => Some("ok".to_owned()),
            "silent" => None,
            "open" => Some(match std::fs::File::open("/etc/hostname") {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
            }),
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
    loop {
        if given.channel.recv(&mut [0; 1]).is_err() {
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
                system_calls: &every_call(),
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

/// A list of every call Linux 6.12 knows but those no helper may make: the
/// list of the run the helper's list is traced from.
fn every_call() -> AllowList {
    AllowList::of(
        (0..=u32::from(u16::MAX))
            .filter_map(SystemCall::from_number)
            .filter(|call| REFUSED.iter().all(|&(name, _)| name != call.word()))
            .map(|call| Entry { call, reason: None }),
    )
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
    then: impl FnOnce(&Program<'_>) -> T,
) -> (T, UnixDatagram) {
    let (channel, theirs) = UnixDatagram::pair().expect("a channel");
    let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
    all.extend(arguments.iter().map(OsStr::new));
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let standard_error = std::io::stderr();
    let mut descriptors: Vec<(BorrowedFd<'_>, RawFd)> =
        vec![(theirs.as_fd(), 1), (standard_error.as_fd(), 2)];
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
        let (helper, channel) = started(arguments, picture, Helper::start);
        let helper =
            helper.unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
        Self { helper, channel }
    }

    /// What it said, within the strictest timeout of its own time: `None`
    /// where it ended without a word.
    fn said(&mut self) -> Option<String> {
        let bound = Bound::new(process_id(self.helper.pidfd()), Timeout::Answer);
        match heard(&self.channel, &mut self.helper, &bound) {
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
    /// filter's end, its processor limit's (`SIGXCPU`), or its own.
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
/// the clock less what its first thread waited for a processor -- as
/// strict as the clock while that thread waits on others of its own, as the
/// work helper's waits on the bands of its resize. Its end is taken, and
/// its processor time read before it is reaped.
fn heard(channel: &UnixDatagram, helper: &mut Helper, bound: &Bound) -> Result<(), Short> {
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
    let bound = Bound::new(process_id(helper.pidfd()), Timeout::Answer);
    let mut messages = Vec::new();
    loop {
        if let Err(short) = heard(channel, helper, &bound) {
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
        let (traced, channel) = started(&["traced", "work"], Some(&picture), trace::traced);
        let mut traced = traced.map_err(|error| atomos_error::said(&error))?;
        for request in requests {
            channel.send(&request).expect("the request");
            let (answer, short) = answer_on(&channel, traced.helper());
            if answer.is_empty() {
                return Err(format!("{what}: no answer: {}", said_short(short.as_ref())).into());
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

/// The status lines of every process this one started that runs the
/// helper: each process whose parent is this one and whose name is the
/// helper's -- its program's name, cut to the kernel's fifteen bytes. Its
/// program's path is not to be read: a confined helper is no longer
/// dumpable, and its `exe` link refuses another process.
fn helpers_statuses() -> Vec<String> {
    let parent = format!("\nPPid:\t{}\n", std::process::id());
    let name = "Name:\tatomos-picture-\n";
    let mut statuses = Vec::new();
    for process in std::fs::read_dir("/proc").expect("the processes").flatten() {
        let Ok(status) = std::fs::read_to_string(process.path().join("status")) else {
            continue;
        };
        if status.starts_with(name) && status.contains(&parent) {
            statuses.push(status);
        }
    }
    statuses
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
    // The helper is confined: no new privileges, and a seccomp filter.
    let statuses = helpers_statuses();
    if statuses.is_empty()
        || !statuses.iter().all(|status| {
            status.contains("\nNoNewPrivs:\t1\n") && status.contains("\nSeccomp:\t2\n")
        })
    {
        return Err(format!("the helper's status: {statuses:?}").into());
    }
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

#[expect(
    clippy::disallowed_methods,
    reason = "the helper inherits the test's standard error for its journal line; nothing is written to it here (CONTRIBUTING.md §6b)"
)]
fn a_helper_whose_channel_fails_ends_its_work_and_is_ended_by_its_filter() -> Result<(), Failed> {
    let directory = directory();
    let (_, picture) = written(directory.path(), "picture.png", b"\x89PNG\r\n\x1a\n");
    // Its channel a file, not a socket: its first receive fails, its work
    // ends, and its exit is a call off its list.
    let (_, channel) = written(directory.path(), "channel", b"");
    let environment = environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let standard_error = std::io::stderr();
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
    match helper.wait_within(Timeout::Answer.duration()) {
        Ok(Some(ChildStatus::Killed(Signal::SYS))) => Ok(()),
        other => {
            let _ = helper.end();
            Err(format!("a helper without a channel: {other:?}").into())
        }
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
        (messages, Some(Short::Overran(Overrun { wall, queued, .. })))
            if messages.is_empty() && wall.saturating_sub(queued) >= Timeout::Answer.duration() => {
        }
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
    // Its own opening of the file: a descriptor shared with an earlier
    // helper would begin where that one's reading ended.
    let picture = std::fs::File::open(path).expect("the photo");
    let started = Instant::now();
    let mut probe = Probe::start(&["helper", "work"], Some(&picture));
    let request = Request::fitted(SCREEN.0, SCREEN.1, Colour::Native).expect("a box");
    probe.channel.send(&request.bytes()).expect("the request");
    let (answer, short) = answer_on(&probe.channel, &mut probe.helper);
    let took = started.elapsed();
    assert!(
        matches!(answer.as_slice(), [(Message::Metadata(_), 0), (Message::Frame(header), 1)]
            if (header.width, header.height) == (2400, 1600)),
        "the first frame: {answer:?}, after {took:?}; {}",
        said_short(short.as_ref())
    );
    let nanoseconds = processor_nanoseconds(probe.helper.pidfd());
    let all = all_threads_nanoseconds(probe.helper.pidfd());
    drop(probe);
    (nanoseconds, took, all)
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
    let since = held::counts();
    let runs = FIRST_FRAME.runs(
        since,
        || {
            let directory = directory();
            let (picture, _) = written(directory.path(), "photo.jpg", photo());
            (directory, picture)
        },
        |(_, picture)| budget_run(picture),
    );
    let note = judged(&runs, budget::reserved_machine())
        .map_err(|why| format!("{why}: {}", said_runs(&runs)))?;
    println!("{note}: {}", said_runs(&runs));
    Ok(())
}

/// One run of the budget: the processor time of the helper's first frame,
/// in nanoseconds, and that of the same decode and resize in this process
/// beside it.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// The helper's first thread's processor time.
    helper: u64,
    /// The decode and resize's, in the thread that measured the run.
    reference: u64,
}

impl Measure for Run {
    fn counts(&self) -> Vec<u64> {
        vec![self.helper, self.reference]
    }

    fn read(counts: &[u64]) -> Option<Self> {
        let [helper, reference] = <[u64; 2]>::read(counts)?;
        Some(Self { helper, reference })
    }
}

/// One run, in a process of its own held to one processor
/// (`atomos_testkit::budget::held`): the helper's first frame of `picture`
/// -- the helper inherits the hold, its threads with it -- and the same
/// decode and resize in this thread.
///
/// What the machine's other work does to a run alone on its core -- the
/// cache and memory all processors share -- still slows it, the helper more
/// than the reference, as it fills fresh memory each time: 107 ms at the
/// median of 186 such runs on a quiet `atomos-build2`, and 125 to 157 in
/// stretches of a few seconds beside other work, its overhead with it
/// (flakemends, 2026-12-25), which no count the kernel keeps per processor
/// shows; the machines expose no counter of instructions. So the absolute
/// budget is judged by the least time of the runs alone, and strictly only
/// on a machine reserved for it.
fn budget_run(picture: &Path) -> Run {
    let helper = first_frame(picture).0;
    let started = thread_nanoseconds();
    let decoded = decode::decode(Format::Jpeg, photo(), Some(SCREEN)).expect("decoded");
    resize::resized(decoded.raster, 2400, 1600).expect("resized");
    Run {
        helper,
        reference: thread_nanoseconds() - started,
    }
}

/// `runs` said one by one, in the order they were taken: the helper's
/// time, its hundredths of the reference's, and whether it was alone.
fn said_runs(runs: &[Held<Run>]) -> String {
    let said: Vec<String> = runs
        .iter()
        .map(|run| {
            format!(
                "{} ns {} hundredths {}",
                run.value.helper,
                overhead(&run.value),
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

/// The budget's verdict on `runs`, on a machine reserved for the budgets
/// where `reserved` says so: what was judged, or why it fails. The
/// overhead -- the helper's time in hundredths of the decode and resize
/// beside it, which a busy machine slows alike -- is judged at the median
/// of every run, on any machine. The absolute budget is judged as every
/// absolute budget is ([`Absolute::judged_where`]): by the least time of
/// the runs alone on their core, nine of them, as what the machine's other
/// work does to the helper's processor time -- its core's other thread, the
/// cache and memory all processors share, their clock -- only adds to it;
/// over the limit, it fails only on the machine reserved for the budgets,
/// as on a shared one other cores' work slows even nine runs alone over it
/// (2 of 300 tests at a heavy load, measurement 0427).
fn judged(runs: &[Held<Run>], reserved: bool) -> Result<String, String> {
    let mut overheads: Vec<u64> = runs.iter().map(|run| overhead(&run.value)).collect();
    overheads.sort_unstable();
    let overhead = overheads[overheads.len() / 2];
    if overhead > OVERHEAD_PERCENT {
        return Err(format!(
            "the first frame took {overhead} hundredths of the decode and resize beside it at the \
             median of {} runs, over the bound of {OVERHEAD_PERCENT}",
            runs.len()
        ));
    }
    let helper: Vec<Held<u64>> = runs.iter().map(|run| run.map(|run| run.helper)).collect();
    let absolute = FIRST_FRAME
        .judged_where(&helper, reserved)
        .map_err(|error| atomos_error::said(&error))?;
    Ok(format!(
        "{absolute}; its overhead, {overhead} hundredths, within {OVERHEAD_PERCENT}"
    ))
}

fn the_budget_says_whether_it_judged_its_absolute_number() -> Result<(), Failed> {
    let run = |helper: u64, overhead: u64, alone: bool| Held {
        value: Run {
            helper,
            reference: helper * 100 / overhead,
        },
        alone,
    };
    // The absolute budget is judged by the shared judgement, on the runs
    // alone (atomos_testkit::budget, whose tests hold its verdicts); the
    // overhead beside it, on every run.
    let within = vec![run(BUDGET_NANOSECONDS, OVERHEAD_PERCENT, true); FIRST_FRAME.count.alone];
    let judged_within = judged(&within, true)?;
    if !judged_within.starts_with(&format!(
        "absolute budget judged on {0} of {0} runs, those alone on their core: the first frame \
         took {BUDGET_NANOSECONDS} ns at the least",
        FIRST_FRAME.count.alone
    )) || !judged_within.ends_with(&format!(
        "its overhead, {OVERHEAD_PERCENT} hundredths, within {OVERHEAD_PERCENT}"
    )) {
        return Err(format!("nine runs alone within: {judged_within}").into());
    }
    // Nine runs alone over the budget on a shared machine: not judged
    // there, said with the figure.
    let over = [run(BUDGET_NANOSECONDS + 100, OVERHEAD_PERCENT, true); 9];
    let elsewhere = judged(&over, false)?;
    if !elsewhere.starts_with(&format!(
        "absolute budget not judged here, on a shared machine: it is judged on the machine \
         reserved for the budgets; 9 of 9 runs had their core to themselves; the first frame \
         took {} ns at the least of those alone",
        BUDGET_NANOSECONDS + 100
    )) {
        return Err(format!("nine runs alone over, shared: {elsewhere}").into());
    }
    match (
        judged(&over, true),
        judged(
            &[run(BUDGET_NANOSECONDS, OVERHEAD_PERCENT + 1, false); 9],
            false,
        ),
        judged(&within[1..], true),
    ) {
        (Err(budget), Err(overhead), Err(reserved))
            if budget.contains("over the budget")
                && overhead.contains("over the bound")
                && reserved.starts_with(
                    "absolute budget not judged on a machine reserved for it: 8 of 8 runs",
                ) =>
        {
            Ok(())
        }
        other => Err(format!("the failures: {other:?}").into()),
    }
}

/// The processor time this thread has used, in nanoseconds, by its own
/// clock (`atomos_testkit::budget::held::thread_time`): its `schedstat`
/// says a running thread's time only to its last tick or switch.
fn thread_nanoseconds() -> u64 {
    u64::try_from(held::thread_time().as_nanos()).unwrap_or(u64::MAX)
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

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_first_frame_measured() {
    let directory = directory();
    let (picture, _) = written(directory.path(), "photo.jpg", photo());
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
/// photo's own space and in Display P3; and the frame's memory written and
/// sealed. The medians of fifteen.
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
        resize::resized(raster, 2400, 1600).expect("resized");
    });
    let resize_whole = median_of_fifteen(&|| whole.raster.clone(), &|raster| {
        resize::resized(raster, 2400, 1600).expect("resized");
    });
    println!(
        "decode at a half: {decode_scaled} ns; whole: {decode_whole} ns; linear resize from the \
         half: {resize_scaled} ns; from the whole: {resize_whole} ns"
    );
    let native = Request::fitted(SCREEN.0, SCREEN.1, Colour::Native).expect("a box");
    let wide = Request::fitted(SCREEN.0, SCREEN.1, Colour::Into(Space::DisplayP3)).expect("a box");
    let read = median_of_fifteen(&nothing, &|()| {
        assert!(metadata::read(photo()).is_ok());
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
    let written = median_of_fifteen(&nothing, &|()| {
        drop(memory::sealed(&frame).expect("sealed"));
    });
    println!(
        "metadata read: {read} ns; answer: {answered} ns; answer in Display P3: {answered_wide} \
         ns; memory written and sealed: {written} ns"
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
        let reference = resize::resized(whole.raster, width, height).expect("resized");
        let (mean, largest) = difference::differences(&reference.pixels, &made.pixels);
        println!(
            "{name}, {width} by {height}: CIEDE2000 from the whole decode resized in linear \
             light, mean {mean:.3}, largest {largest:.3}"
        );
    }
}
