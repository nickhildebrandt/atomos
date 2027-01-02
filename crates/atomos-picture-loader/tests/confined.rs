// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper confined: its list of system calls, the trace of its
//! reference work; what its confinement refuses (decision 0139, rules
//! R22.52); a JPEG opened through the program's side under the helper's own
//! confinement, end to end -- whole, fitted and a region of it --, also
//! while the person's other processes hold more descriptors in flight than
//! the helper may open, and why it hands over none (decision 0247 §3); its
//! descriptor 0, the sealed copy of the picture the program read and never
//! the person's file; a picture of the most pixels decoded within its
//! limits and one a pixel past refused before its pixels are allocated;
//! the helpers it finds by descent exactly those it started; the memory a
//! profile inflating past its bound takes, and the heaviest pictures the
//! helper takes answered within its limits (codequality-r19-1); and the
//! first frame's processor time against its budget (rule R22.7,
//! measurement 0173).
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
//! that layer, where it succeeds. Started under the name [`SEALED_PROBE`],
//! by the loader itself, it says by its exit status what its descriptor 0
//! is. Every probe and helper is handed the picture as the loader hands it
//! (`Loader::start_copied`): a copy in a memory file sealed against every
//! change. The end-to-end tests start the helper as Cargo built it.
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
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use atomos_colour::MOST_PROFILE_BYTES;
use atomos_confinement::channel::{self as framed, Channel, Serving as _};
use atomos_confinement::helper::{Ended, given};
use atomos_confinement::launch::{self, Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, forbid_privileges, limit_resources, restrict_access, restrict_system_calls,
};
use atomos_confinement::parent::Failure;
use atomos_confinement::runnable::Asked;
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_metadata::{Orientation, Record};
use atomos_picture::client::{Error, Loader};
use atomos_picture::protocol::{
    self, Colour, Dropped, Format, LONGEST_MESSAGE, Malformed, Message, Pixels, Refusal, Request,
};
use atomos_picture_loader::decode::{self, Wanted};
use atomos_picture_loader::{LARGEST_FRAME, LIMITS, answer, memory, system_calls, work};
use atomos_raster::{Channels, CodePoints, Layout, MOST_PIXELS, Region, Sample as RasterSample};
use atomos_statistics::{BudgetSequence, Level, Sample};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{SEALS, fcntl_get_seals, fcntl_getfl, memfd_sealed};
use atomos_syscall::io::fcntl_getfd;
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg, shutdown_reading};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::budget::held::{self, Count, Held, Measure};
use atomos_testkit::budget::{self, Absolute, Statistic};
use atomos_testkit::golden::Judged;
use atomos_testkit::run::{Bound, Overrun};
use atomos_testkit::timeout::Timeout;
use moxcms::ColorProfile;

use common::directories::directory;
use common::{difference, frames, images};

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The list's file, which a blessed run writes.
const LIST_FILE: &str = "data/system-calls";

/// The helper, as Cargo built it for the tests.
const HELPER: &str = env!("CARGO_BIN_EXE_atomos-picture-loader");

/// The first frame's budget of processor time, in nanoseconds, from a
/// 24-megapixel JPEG to the frame a screen of 2560 by 1600 shows -- the
/// helper's start, confinement, reading, metadata, decoding and handing
/// over together (measurement 0173). Built as an image ships it, the
/// research's 100 ms. A test build is held to 140 ms: its metadata reader
/// is unoptimised (14 ms against 2) and its decoders are optimised without
/// link-time optimisation. The time is the helper's first thread's, the
/// one that decodes, so that it is the time from the request to the frame
/// on an idle machine.
///
/// The figures were measured with the helper's old resize: decoded at a
/// half, then filtered to 2400 by 1600 in linear light on eight threads,
/// it took 88 to 93 ms as shipped and 100 to 111 in a test build
/// (measurement 0173, its second addendum). The helper resizes no more
/// (decision 0421 point 7): its frame is the half itself, 3000 by 2000,
/// which these budgets, kept as they were, now hold without the resize.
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
/// processor time the same decode takes in the test's own process beside
/// it: what the helper adds -- its start, confinement, metadata and
/// handing over -- held in every run, as a busy machine slows both alike.
/// Measured at 114 to 117 built as an image ships it and 114 in a test
/// build, quiet, when both sides also resized; kept as it was now that
/// neither does, the reference the decode at the frame's reduction alone.
const OVERHEAD_PERCENT: u64 = 160;

/// The screen a first frame is made for.
const SCREEN: (u32, u32) = (2560, 1600);

/// The name this binary is started under, by a link to it, to be the
/// sealed probe ([`sealed_probe`]): the loader starts a helper with no
/// arguments, so the probe it starts is told by its name alone.
const SEALED_PROBE: &str = "sealed-probe";

/// The sealed probe's exit status where its descriptor 0 is a memory file
/// sealed against writing, growing, shrinking and further seals.
const SEALED_COPY: i32 = 80;

/// The sealed probe's exit status where its descriptor 0 is no memory file.
const NOT_A_MEMORY_FILE: i32 = 81;

/// The sealed probe's exit status where its descriptor 0 is a memory file
/// without every one of those seals.
const UNSEALED: i32 = 82;

/// The sealed probe's exit status where its descriptor 0's seals could not
/// be read.
const SEALS_UNREAD: i32 = 83;

/// Finished pixels in the picture's own space.
const NATIVE: Pixels = Pixels::Finished(Colour::Native);

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    let name = arguments
        .first()
        .and_then(|program| Path::new(program).file_name());
    if name == Some(OsStr::new(SEALED_PROBE)) {
        sealed_probe();
    }
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    // One test at a time: the budget is processor time, which a test
    // tracing or starting helpers beside it would inflate.
    atomos_test_harness::main(Threads::Main, |_| trials())
}

/// The tests, in the order they run.
fn trials() -> Vec<Trial> {
    vec![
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
            "a_picture_handed_as_a_sealed_copy_is_the_frame_the_work_makes_of_its_bytes",
            a_picture_handed_as_a_sealed_copy_is_the_frame_the_work_makes_of_its_bytes,
        ),
        Trial::test(
            "the_helpers_descriptor_0_is_a_memory_file_sealed_against_every_change",
            the_helpers_descriptor_0_is_a_memory_file_sealed_against_every_change,
        ),
        Trial::test(
            "a_region_is_opened_through_the_loader_as_the_cut_of_the_whole_decode",
            a_region_is_opened_through_the_loader_as_the_cut_of_the_whole_decode,
        ),
        Trial::test(
            "a_region_outside_the_picture_is_refused_and_the_helper_goes_on",
            a_region_outside_the_picture_is_refused_and_the_helper_goes_on,
        ),
        Trial::test(
            "a_picture_of_the_most_pixels_is_decoded_within_the_helpers_limits",
            a_picture_of_the_most_pixels_is_decoded_within_the_helpers_limits,
        ),
        Trial::test(
            "a_picture_a_pixel_past_the_most_is_refused_before_its_pixels_are_allocated",
            a_picture_a_pixel_past_the_most_is_refused_before_its_pixels_are_allocated,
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
            "the_loader_says_a_refusal_and_goes_on_and_refuses_a_helper_by_a_relative_path",
            the_loader_says_a_refusal_and_goes_on_and_refuses_a_helper_by_a_relative_path,
        ),
        Trial::test(
            "the_filter_lets_fcntl_run_only_to_read_a_descriptors_own_flags",
            the_filter_lets_fcntl_run_only_to_read_a_descriptors_own_flags,
        ),
        Trial::test(
            "the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does",
            the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does,
        ),
        Trial::test(
            "a_helper_that_does_not_answer_or_ends_early_is_said_as_such",
            a_helper_that_does_not_answer_or_ends_early_is_said_as_such,
        ),
        Trial::test(
            "a_wait_for_an_answer_finds_a_hanging_helper_by_its_own_time_and_says_an_ended_one",
            a_wait_for_an_answer_finds_a_hanging_helper_by_its_own_time_and_says_an_ended_one,
        ),
        Trial::test(
            "a_png_profile_inflating_past_its_bound_takes_the_helper_no_more_than_twice_the_bound",
            a_png_profile_inflating_past_its_bound_takes_the_helper_no_more_than_twice_the_bound,
        ),
        // The heaviest pictures, each a helper's whole limits, are built
        // for coverage too slowly to be answered within its processor
        // time: counted, they measure the counting, as the budget does.
        Trial::test(
            "the_largest_frame_converted_is_answered_within_the_helper_s_limits",
            the_largest_frame_converted_is_answered_within_the_helper_s_limits,
        )
        .with_ignored_flag(cfg!(coverage)),
        Trial::test(
            "the_largest_profile_a_table_may_fill_is_answered_within_the_helper_s_limits",
            the_largest_profile_a_table_may_fill_is_answered_within_the_helper_s_limits,
        )
        .with_ignored_flag(cfg!(coverage)),
        Trial::test(
            "a_progressive_cmyk_jpeg_of_the_most_pixels_is_answered_within_the_helper_s_limits",
            a_progressive_cmyk_jpeg_of_the_most_pixels_is_answered_within_the_helper_s_limits,
        )
        .with_ignored_flag(cfg!(coverage)),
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
    ]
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
/// `F_GETFL`), `socket` (a call off the list), or a mapping by its word
/// (`atomos_confinement::runnable::Asked`; `executable` maps its
/// picture). Never returns: it waits on its channel until it is ended, or,
/// its work ended, ends as the helper does.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    let Ok(mut given) = given(&[]) else {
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
                let ended = work(&mut given.input, &given.channel);
                layers::ended("the decode helper's work ended", &ended);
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
            // What it says is what came of the mapping
            // (`atomos_confinement::runnable`): what the kernel made, or
            // why it refused it.
            word => Some(Asked::named(word).map_or_else(
                || format!("unknown action {word:?}"),
                |asked| asked.said(Some(given.input.as_fd())),
            )),
        },
    };
    if let Some(said) = said {
        let _ = given.channel.answer(said.as_bytes(), &[]);
    }
    // It waits as the helper waits for a request, by the call on its list.
    loop {
        if recvmsg(&given.channel, &mut [0; 1], RecvFlags::empty()).is_err() {
            std::process::exit(0);
        }
    }
}

/// The sealed probe: this binary started under the name [`SEALED_PROBE`]
/// -- by the loader itself, as it starts the helper, without arguments --
/// says by its exit status what its descriptor 0 is, before it lays any
/// layer or reads a byte: [`SEALED_COPY`] for a memory file -- its link in
/// `/proc/self/fd` names `/memfd:` (`proc(5)`) -- holding the seals against
/// writing, growing, shrinking and further seals (`fcntl(2)`'s
/// `F_GET_SEALS`); [`NOT_A_MEMORY_FILE`], [`UNSEALED`] or [`SEALS_UNREAD`]
/// otherwise. It answers no request: its exit is its answer.
fn sealed_probe() -> ! {
    let standard_input = std::io::stdin();
    let named = std::fs::read_link("/proc/self/fd/0").ok();
    let memory_file = named
        .as_deref()
        .and_then(Path::to_str)
        .is_some_and(|name| name.starts_with("/memfd:"));
    let status = if memory_file {
        match fcntl_get_seals(standard_input.as_fd()) {
            Ok(seals) if seals.contains(SEALS) => SEALED_COPY,
            Ok(_) => UNSEALED,
            Err(_) => SEALS_UNREAD,
        }
    } else {
        NOT_A_MEMORY_FILE
    };
    std::process::exit(status)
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
                beneath: &[],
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
                restrict_access(&[])?;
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

/// `bytes` as the program hands a picture to its helper: copied into a
/// memory file sealed against every change, by the one maker of such a
/// copy, as `Loader::start_copied` makes it. Each helper is handed a copy
/// of its own: one shared with an earlier helper would begin where that
/// one's reading ended.
fn copied(bytes: &[u8]) -> std::fs::File {
    memfd_sealed("picture", bytes)
        .unwrap_or_else(|error| panic!("the sealed copy: {}", atomos_error::said(&error)))
}

/// A probe started with `arguments` -- its channel the test's, and
/// `picture`, a sealed copy ([`copied`]), as its descriptor 0 where there
/// is one -- or traced where `traced`.
struct Probe {
    helper: Helper,
    channel: Channel,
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
) -> (T, Channel) {
    let (channel, theirs) = framed::pair().expect("a channel");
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
    #[expect(
        clippy::disallowed_methods,
        reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
    )]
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
    #[expect(
        clippy::disallowed_methods,
        reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
    )]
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
        let length = recvmsg(&self.channel, &mut said, RecvFlags::empty())
            .expect("what it said")
            .length;
        // An empty message is the channel's end: the probe ended without a
        // word.
        (length > 0).then(|| String::from_utf8_lossy(&said[..length]).into_owned())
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
    run_on(arguments, None)
}

/// The probe run with `arguments` to its end, `picture` its descriptor 0
/// where there is one: what it said, and how it ended.
fn run_on(arguments: &[&str], picture: Option<&std::fs::File>) -> (Option<String>, ChildStatus) {
    let mut probe = Probe::start(arguments, picture);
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
/// a helper a busy machine kept from a processor counts none of that
/// wait. Its end is taken, and its processor time read before
/// it is reaped.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn heard(channel: &Channel, helper: &mut Helper, bound: &mut Bound) -> Result<(), Short> {
    loop {
        let rest = Timespec::from(bound.rest().map_err(Short::Overran)?);
        let ended = {
            let pidfd = helper.pidfd();
            let mut waited = [
                PollFd::new(channel, PollFlags::IN),
                PollFd::new(&pidfd, PollFlags::IN),
            ];
            poll(&mut waited, Some(&rest)).expect("polled");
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

/// How `helper`, whose channel ended, ended: waited for within the
/// strictest timeout, its processor time read before it is reaped.
fn ended_short(helper: &mut Helper) -> Short {
    let processor_nanoseconds = all_threads_nanoseconds(helper.pidfd());
    match helper.wait_within(Timeout::Answer.duration()) {
        Ok(Some(status)) => Short::Ended {
            status,
            processor_nanoseconds,
        },
        other => Short::Unreadable(format!("its channel ended, the helper not: {other:?}")),
    }
}

/// Whether `channel` has something to read now, without waiting.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn readable_now(channel: &Channel) -> bool {
    let mut waited = [PollFd::new(channel, PollFlags::IN)];
    poll(&mut waited, Some(&Timespec::from(Duration::ZERO))).expect("polled");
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
fn answer_on(channel: &Channel, helper: &mut Helper) -> (Vec<(Message, usize)>, Option<Short>) {
    let mut bound = Bound::new(process_id(helper.pidfd()), Timeout::Answer);
    let mut messages = Vec::new();
    loop {
        if let Err(short) = heard(channel, helper, &mut bound) {
            return (messages, Some(short));
        }
        let mut buffer = vec![0; LONGEST_MESSAGE];
        let received = match recvmsg(channel, &mut buffer, RecvFlags::empty()) {
            Ok(received) => received,
            Err(error) => {
                return (
                    messages,
                    Some(Short::Unreadable(atomos_error::said(&error))),
                );
            }
        };
        assert!(!received.data_cut, "a message longer than the longest");
        // An empty message is the channel's end: the helper's own, which
        // is waited for.
        if received.length == 0 {
            return (messages, Some(ended_short(helper)));
        }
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
fn requested(channel: &Channel, request: &[u8]) -> std::fs::File {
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

/// `bytes` written into `directory` as `name`, and opened: a file of the
/// test's, never a picture handed to a helper.
fn written(directory: &Path, name: &str, bytes: &[u8]) -> (PathBuf, std::fs::File) {
    let path = directory.join(name);
    std::fs::write(&path, bytes).expect("the file written");
    let file = std::fs::File::open(&path).expect("the file opened");
    (path, file)
}

/// The bytes of a GIF, which the helper refuses.
const GIF: &[u8] = b"GIF89a\x01\x00\x01\x00";

/// The bytes of a PNG's signature alone.
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// A picture of the reference work: what it is, its bytes and the requests
/// asked of it.
type Reference = (&'static str, Vec<u8>, Vec<Vec<u8>>);

/// The pictures of the reference work and the requests asked of each: a
/// JPEG with EXIF and a Display P3 profile, fitted, whole in sRGB, as
/// planes and a region of it; a JPEG turned by its XMP; a grey JPEG; a
/// sixteen-bit PNG of another profile, converted; a GIF, refused.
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
        Request::fitted(width, height, NATIVE)
            .expect("a box")
            .bytes()
            .to_vec()
    };
    let region = Region {
        x: 100,
        y: 100,
        width: 800,
        height: 600,
    };
    vec![
        (
            "a JPEG",
            jpeg,
            vec![
                fitted(400, 400),
                Request::whole(Pixels::Finished(Colour::Into(CodePoints::SRGB)))
                    .expect("whole")
                    .bytes()
                    .to_vec(),
                Request::fitted(400, 400, Pixels::Planes)
                    .expect("a box")
                    .bytes()
                    .to_vec(),
                Request::fitted(400, 400, NATIVE)
                    .and_then(|request| request.of_region(region))
                    .expect("a region")
                    .bytes()
                    .to_vec(),
            ],
        ),
        (
            "a JPEG turned by its XMP",
            images::with_xmp(&images::photo_jpeg(320, 240), &images::xmp(8)),
            vec![fitted(100, 100)],
        ),
        (
            "a grey JPEG",
            images::grey_jpeg(320, 240),
            vec![fitted(100, 100)],
        ),
        ("a PNG", png, vec![fitted(32, 32)]),
        ("a GIF", GIF.to_vec(), vec![fitted(32, 32)]),
    ]
}

/// Verifies: REQ-PERM-124. Technique: trace -- the reference work under a
/// list of every call, each picture handed as a sealed copy. Oracle: the
/// list compiled into the helper, `data/system-calls`, holds exactly the
/// calls the work makes after its confinement (`ATOMOS_BLESS=1` writes it
/// again).
fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let mut made = BTreeSet::new();
    for (what, bytes, requests) in reference() {
        let picture = copied(&bytes);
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
    // The list compiled into the helper, whose margin the list made again
    // from the trace keeps.
    let list = AllowList::read(atomos_picture_loader::SYSTEM_CALLS)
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

/// Verifies: REQ-PERM-122. Technique: breakers with controls -- a helper
/// running unnamed, one named that runs no longer. Oracle: the helpers
/// found by descent ([`helpers_statuses`]) are exactly those started, each
/// confined.
fn the_helpers_found_are_exactly_those_started() -> Result<(), Failed> {
    let request = Request::fitted(32, 32, NATIVE).expect("a box");
    // A helper past its start: its refusal of the GIF is said by the
    // helper's program.
    let refusing = || -> Result<Loader, Failed> {
        let mut loader = Loader::start_copied(Path::new(HELPER), GIF)
            .map_err(|error| atomos_error::said(&error))?;
        match loader.frame(request, Timeout::Answer.duration(), LARGEST_FRAME) {
            Err(Error::Refused {
                refusal: Refusal::Unsupported,
            }) => Ok(loader),
            other => Err(format!("a GIF: {other:?}").into()),
        }
    };
    let first_loader = refusing()?;
    let second_loader = refusing()?;
    let first = process_id(first_loader.pidfd().ok_or("the first helper not kept")?);
    let second = process_id(second_loader.pidfd().ok_or("the second helper not kept")?);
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

/// Verifies: REQ-FORMAT-45, REQ-FORMAT-52, REQ-PERM-122. Technique: end to
/// end -- a turned photo through the loader, its box and then whole.
/// Oracle: decision 0247 as decision 0421 amends it: the box turned by the
/// orientation, 400 by 300 stored, is the quarter's exactly; the
/// orientation block read by the client; the helper confined (`/proc`'s status: no new
/// privileges, a seccomp filter); the whole picture at its own scale.
fn a_jpeg_is_opened_through_the_loader_under_the_helpers_own_confinement() -> Result<(), Failed> {
    // Its orientation in XMP alone, which the metadata engine reads under
    // the helper's own list as it reads EXIF.
    let jpeg = images::with_xmp(&images::photo_jpeg(1600, 1200), &images::xmp(6));
    let mut loader = Loader::start_copied(Path::new(HELPER), &jpeg)
        .map_err(|error| atomos_error::said(&error))?;
    // The screen's box in the orientation the photo is shown in: portrait.
    let request = Request::fitted(300, 400, NATIVE).expect("a box");
    let frame = loader
        .frame(request, Timeout::Answer.duration(), LARGEST_FRAME)
        .map_err(|error| atomos_error::said(&error))?;
    let header = *frame.header();
    if (header.width, header.height, header.reduction) != (400, 300, 4)
        || header.format != Format::Jpeg
        || header.layout != Layout::Interleaved(Channels::Rgb)
        || header.sample != RasterSample::U8
        || header.colour != CodePoints::SRGB
    {
        return Err(format!("the first frame: {header:?}").into());
    }
    if Some(frame.orientation()) != Orientation::of_exif(6) {
        return Err(format!("the orientation: {:?}", frame.orientation()).into());
    }
    let pixels = frame.pixels().map_err(|error| atomos_error::said(&error))?;
    if u64::try_from(pixels.len()).ok() != Some(header.length()) {
        return Err(format!("{} bytes of pixels for {header:?}", pixels.len()).into());
    }
    // The helper is confined: no new privileges, and a seccomp filter. It
    // is the one helper running, the loader's.
    let helper = process_id(loader.pidfd().ok_or("no helper kept")?);
    confined(&helpers_statuses(&BTreeSet::from([helper]))?)?;
    // The whole photo follows on the same helper.
    let whole = loader
        .frame(the_whole(), Timeout::Answer.duration(), LARGEST_FRAME)
        .map_err(|error| atomos_error::said(&error))?;
    let header = whole.header();
    if (header.width, header.height, header.reduction) != (1600, 1200, 1) {
        return Err(format!("the whole frame: {header:?}").into());
    }
    match loader.end() {
        Ok(Some(ChildStatus::Killed(Signal::KILL))) => Ok(()),
        other => Err(format!("the helper ended: {other:?}").into()),
    }
}

/// A request for the whole picture, finished in its own space.
fn the_whole() -> Request {
    Request::whole(NATIVE).expect("whole")
}

/// Verifies: REQ-SEC-85, REQ-FORMAT-45. Technique: differential -- the
/// frame the confined helper hands over of a sealed copy against the work
/// done on the same bytes in this process, a PNG and a JPEG each, fitted
/// in sRGB, whole and as planes. Oracle: decision 0247, "The person's file
/// in the helper": the helper decodes exactly the bytes the program read,
/// so its confinement and the copy change no header and no pixel.
fn a_picture_handed_as_a_sealed_copy_is_the_frame_the_work_makes_of_its_bytes() -> Result<(), Failed>
{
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
        let mut loader = Loader::start_copied(Path::new(HELPER), &bytes)
            .map_err(|error| atomos_error::said(&error))?;
        for request in [
            Request::fitted(32, 32, Pixels::Finished(Colour::Into(CodePoints::SRGB)))
                .expect("a box"),
            the_whole(),
            Request::fitted(32, 32, Pixels::Planes).expect("a box"),
        ] {
            let frame = loader
                .frame(request, Timeout::Answer.duration(), LARGEST_FRAME)
                .map_err(|error| atomos_error::said(&error))?;
            let pixels = frame.pixels().map_err(|error| atomos_error::said(&error))?;
            let worked = answer(&bytes, request).map_err(|refusal| {
                format!("{name}, {request:?}: {}", atomos_error::said(&refusal))
            })?;
            if (*frame.header(), &pixels) != (worked.header, &worked.pixels) {
                return Err(format!(
                    "{name}, {request:?}: the helper's {:?}, the work's {:?}",
                    frame.header(),
                    worked.header
                )
                .into());
            }
        }
    }
    Ok(())
}

/// Verifies: REQ-SEC-85. Technique: probe with controls -- this binary
/// started by the loader as its helper, under the name that makes it the
/// sealed probe ([`sealed_probe`]); and, as the controls that the probe
/// tells a copy from what is not one, the same probe handed a file of the
/// test's and a memory file open to every change. Oracle: decision 0247,
/// "The person's file in the helper" (closed 2026-12-31): descriptor 0 is
/// a memory file (`proc(5)`: its link names `/memfd:`) sealed against
/// writing, growing, shrinking and further seals (`fcntl(2)`,
/// `F_GET_SEALS`) -- never the person's file.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts its probe by the launcher itself, handed a file and an unsealed memory as descriptor 0, which the one start of a helper never hands (decision 0350)"
)]
fn the_helpers_descriptor_0_is_a_memory_file_sealed_against_every_change() -> Result<(), Failed> {
    let directory = directory();
    let probe = directory.path().join(SEALED_PROBE);
    std::os::unix::fs::symlink(this_binary(), &probe)
        .map_err(|error| format!("the probe's link: {}", atomos_error::said(&error)))?;
    let mut loader =
        Loader::start_copied(&probe, PNG_SIGNATURE).map_err(|error| atomos_error::said(&error))?;
    match loader.frame(the_whole(), Timeout::Answer.duration(), LARGEST_FRAME) {
        Err(Error::Helper(Failure::Ended {
            ending: launch::Ending(ChildStatus::Exited(SEALED_COPY)),
            ..
        })) => {}
        other => return Err(format!("the probe the loader started: {other:?}").into()),
    }
    let (_, file) = written(directory.path(), "picture.png", PNG_SIGNATURE);
    let open = frames::memory();
    let environment = launch::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    for (what, given, expected) in [
        ("a file", &file, NOT_A_MEMORY_FILE),
        ("a memory file open to every change", &open, UNSEALED),
    ] {
        let mut helper = Helper::start(&Program {
            path: &probe,
            arguments: &[],
            descriptors: &[(given.as_fd(), 0)],
            environment: &environment,
        })
        .map_err(|error| atomos_error::said(&error))?;
        match helper.wait_within(Timeout::Answer.duration()) {
            Ok(Some(ChildStatus::Exited(status))) if status == expected => {}
            other => {
                let _ = helper.end();
                return Err(format!("the probe handed {what}: {other:?}").into());
            }
        }
    }
    Ok(())
}

/// The region of the photo the region tests ask for, of 1600 by 1200: its
/// box's fit, 300 by 214, held by the half, whose frame of it is 351 by
/// 251 from the half's column 50 and row 101.
const REGION: Region = Region {
    x: 101,
    y: 203,
    width: 700,
    height: 500,
};

/// Verifies: REQ-FORMAT-45, REQ-FORMAT-52. Technique: differential, end to
/// end -- a region through the loader against the whole photo decoded at
/// the same reduction in this process, and cut. Oracle: decision 0421
/// point 7 and `protocol::reduced`: the region's frame is the reduced
/// picture's pixels it touches, from its first pixel's reduced column and
/// row, rounded down, to its end's, rounded up.
fn a_region_is_opened_through_the_loader_as_the_cut_of_the_whole_decode() -> Result<(), Failed> {
    let jpeg = images::photo_jpeg(1600, 1200);
    let mut loader = Loader::start_copied(Path::new(HELPER), &jpeg)
        .map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(300, 300, NATIVE)
        .and_then(|request| request.of_region(REGION))
        .expect("a region");
    let frame = loader
        .frame(request, Timeout::Answer.duration(), LARGEST_FRAME)
        .map_err(|error| atomos_error::said(&error))?;
    let header = *frame.header();
    if header.region != REGION || (header.width, header.height, header.reduction) != (351, 251, 2) {
        return Err(format!("the region's frame: {header:?}").into());
    }
    let whole = decode::decode(
        Format::Jpeg,
        &jpeg,
        Wanted {
            region: None,
            within: Some((800, 600)),
            pixels: NATIVE,
            most: None,
        },
    )
    .map_err(|refusal| format!("the whole decode: {}", atomos_error::said(&refusal)))?;
    let cut = whole
        .raster
        .region(Region {
            x: 50,
            y: 101,
            width: 351,
            height: 251,
        })
        .map_err(|error| format!("the cut: {}", atomos_error::said(&error)))?;
    let raster = frame.raster().map_err(|error| atomos_error::said(&error))?;
    if whole.reduction != 2 || raster.packed_bytes() != cut.packed_bytes() {
        return Err(format!(
            "the region's pixels differ from the whole decode's at 1 in {}, cut",
            whole.reduction
        )
        .into());
    }
    Ok(())
}

/// Verifies: REQ-FORMAT-47, REQ-PAINT-9. Technique: boundary value -- a
/// region a column past the picture's right edge, then the same region
/// moved within it, asked first with a bound of no byte at all. Oracle: the
/// protocol (`Refusal::Region`) and REQ-PAINT-9: a region outside the
/// picture is refused, a frame past the bound the program names is
/// refused as `Error::Larger`, and neither ends the helper: the same
/// process answers the region within the bound.
fn a_region_outside_the_picture_is_refused_and_the_helper_goes_on() -> Result<(), Failed> {
    let jpeg = images::photo_jpeg(64, 48);
    let mut loader = Loader::start_copied(Path::new(HELPER), &jpeg)
        .map_err(|error| atomos_error::said(&error))?;
    let asked = |x: u32| {
        Request::fitted(16, 16, NATIVE)
            .and_then(|request| {
                request.of_region(Region {
                    x,
                    y: 0,
                    width: 8,
                    height: 8,
                })
            })
            .expect("a region")
    };
    match loader.frame(asked(57), Timeout::Answer.duration(), LARGEST_FRAME) {
        Err(Error::Refused {
            refusal: Refusal::Region,
        }) => {}
        other => return Err(format!("a region past the edge: {other:?}").into()),
    }
    let helper = process_id(loader.pidfd().ok_or("no helper kept")?);
    match loader.frame(asked(56), Timeout::Answer.duration(), 0) {
        Err(Error::Larger { length, most: 0 }) if length > 0 => {}
        other => return Err(format!("a frame past a bound of nought: {other:?}").into()),
    }
    let frame = loader
        .frame(asked(56), Timeout::Answer.duration(), LARGEST_FRAME)
        .map_err(|error| atomos_error::said(&error))?;
    if frame.header().region.x != 56 {
        return Err(format!("the region at the edge: {:?}", frame.header()).into());
    }
    let answering = process_id(loader.pidfd().ok_or("no helper kept")?);
    if answering != helper {
        return Err(format!(
            "the frame past the bound ended the helper {helper}: {answering} answered"
        )
        .into());
    }
    match loader.end() {
        Ok(Some(ChildStatus::Killed(Signal::KILL))) => Ok(()),
        other => Err(format!("the helper ended: {other:?}").into()),
    }
}

/// The side of a square picture of exactly `MOST_PIXELS`, 2^28.
const MOST_SIDE: u32 = 16_384;

/// Verifies: REQ-SEC-84. Technique: boundary value -- a black PNG of
/// exactly `MOST_PIXELS` (16384 by 16384), decoded whole by the helper as
/// Cargo built it, under its own confinement and limits. Oracle:
/// REQ-SEC-84's limits, sized for two of the largest frame and a
/// gibibyte: the picture decodes -- the helper has no refusal for a
/// decode its address space would not hold, and this one fits -- into a
/// frame of 16384 by 16384 grey samples, and the helper answers, never
/// ended by a limit: its frame comes, and it waits for the next request
/// until the test ends it. Its peak address space (`VmPeak`) lies within
/// its limit, and holds the frame's 256 MiB, which shows the peak sees the
/// pixels' allocation that the test a pixel past says is never made.
///
/// Its processor time: the helper inflates 256 MiB of noughts and writes
/// them into the frame's memory, the decoders optimised in a test build
/// as in an image; within the helper's limit of thirty seconds and the
/// answer's timeout by far, unmeasured. It runs on the main thread, one
/// test at a time, as all of this file's do.
fn a_picture_of_the_most_pixels_is_decoded_within_the_helpers_limits() -> Result<(), Failed> {
    if u64::from(MOST_SIDE) * u64::from(MOST_SIDE) != MOST_PIXELS {
        return Err("the picture is not of the most pixels".into());
    }
    let png = images::black_png(MOST_SIDE, MOST_SIDE);
    let mut loader = Loader::start_copied(Path::new(HELPER), &png)
        .map_err(|error| atomos_error::said(&error))?;
    let frame = loader
        .frame(the_whole(), Timeout::Answer.duration(), LARGEST_FRAME)
        .map_err(|error| {
            format!(
                "the picture of the most pixels: {}",
                atomos_error::said(&error)
            )
        })?;
    let peak = peak_address_space(loader.pidfd().ok_or("no helper kept")?);
    let header = *frame.header();
    if (header.width, header.height, header.reduction) != (MOST_SIDE, MOST_SIDE, 1)
        || header.layout != Layout::Interleaved(Channels::Grey)
        || header.sample != RasterSample::U8
        || header.length() != MOST_PIXELS
    {
        return Err(format!("the frame of the most pixels: {header:?}").into());
    }
    // Its last row, black.
    let row = usize::try_from(MOST_SIDE).map_err(|error| atomos_error::said(&error))?;
    let mut last = vec![0xff; row];
    std::os::unix::fs::FileExt::read_exact_at(
        frame.memory(),
        &mut last,
        MOST_PIXELS - u64::from(MOST_SIDE),
    )
    .map_err(|error| atomos_error::said(&error))?;
    if last.iter().any(|&sample| sample != 0) {
        return Err("the last row of the frame is not black".into());
    }
    if !(MOST_PIXELS..=LIMITS.address_space).contains(&peak) {
        return Err(format!(
            "the helper's peak address space, {peak} bytes, against its limit of {} and the \
             frame's {MOST_PIXELS}",
            LIMITS.address_space
        )
        .into());
    }
    drop(frame);
    match loader.end() {
        Ok(Some(ChildStatus::Killed(Signal::KILL))) => Ok(()),
        other => Err(format!("the helper ended: {other:?}").into()),
    }
}

/// Verifies: REQ-SEC-84. Technique: boundary value -- a black PNG of one
/// column more than the most pixels (16385 by 16384), decoded whole under
/// the helper's own confinement. Oracle: `atomos_raster::bounded`: a
/// picture past `MOST_PIXELS` is refused as too many pixels from its
/// header, before its pixels are allocated. Its peak address space
/// (`VmPeak`) stays below the pixels' bytes at one byte a pixel -- the
/// least any frame of it takes, some 256 MiB --: had they been allocated
/// the peak would hold them on top of the helper's own mapping, which is
/// tens of MiB -- its program, libraries, the metadata reader's thread's
/// stack, its one arena and the 2 MB file: 76 MiB with a whole
/// 24-megapixel decode in it (measurement 0362) --, so a peak below them
/// is a helper that never reserved them.
fn a_picture_a_pixel_past_the_most_is_refused_before_its_pixels_are_allocated() -> Result<(), Failed>
{
    let (width, height) = (MOST_SIDE + 1, MOST_SIDE);
    let png = images::black_png(width, height);
    let mut loader = Loader::start_copied(Path::new(HELPER), &png)
        .map_err(|error| atomos_error::said(&error))?;
    match loader.frame(the_whole(), Timeout::Answer.duration(), LARGEST_FRAME) {
        Err(Error::Refused {
            refusal: Refusal::TooManyPixels(_),
        }) => {}
        other => return Err(format!("a picture a pixel past the most: {other:?}").into()),
    }
    let peak = peak_address_space(loader.pidfd().ok_or("no helper kept")?);
    let pixels = u64::from(width) * u64::from(height);
    if peak >= pixels {
        return Err(format!(
            "the helper's peak address space, {peak} bytes, reached the {pixels} of the pixels \
             it refused"
        )
        .into());
    }
    match loader.end() {
        Ok(Some(ChildStatus::Killed(Signal::KILL))) => Ok(()),
        other => Err(format!("the helper ended: {other:?}").into()),
    }
}

/// Verifies: REQ-PAINT-10. Technique: regression, end to end. Oracle: the
/// frame comes whole and then the whole picture.
///
/// The red of 2026-12-23 made on purpose (archreview-r37 R37-2): while the
/// person's other processes hold more descriptors in flight than the
/// helper may open -- a stage of tests passing hundreds at once did -- the
/// kernel refused the helper's send of the frame's memory
/// (`ETOOMANYREFS`), its work ended, and its exit, a call off its list,
/// ended it before it answered. The program makes the memory and sends it
/// under its own limit, so the frame comes.
fn a_frame_is_handed_over_while_the_person_has_more_descriptors_in_flight_than_the_helper_may_open()
-> Result<(), Failed> {
    let jpeg = images::with_exif(&images::photo_jpeg(1600, 1200), &images::exif(6, "Camera"));
    let held = in_flight(descriptors_allowed() + 1);
    let mut loader = Loader::start_copied(Path::new(HELPER), &jpeg)
        .map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(300, 400, NATIVE).expect("a box");
    let frame = loader
        .frame(request, Timeout::Answer.duration(), LARGEST_FRAME)
        .map_err(|error| atomos_error::said(&error))?;
    // The box turned, 400 by 300 stored: the quarter exactly.
    if (frame.header().width, frame.header().height) != (400, 300) {
        return Err(format!("the first frame: {:?}", frame.header()).into());
    }
    let whole = loader
        .frame(the_whole(), Timeout::Answer.duration(), LARGEST_FRAME)
        .map_err(|error| atomos_error::said(&error))?;
    if (whole.header().width, whole.header().height) != (1600, 1200) {
        return Err(format!("the whole frame: {:?}", whole.header()).into());
    }
    drop(held);
    match loader.end() {
        Ok(Some(ChildStatus::Killed(Signal::KILL))) => Ok(()),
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

/// Verifies: REQ-PERM-293. Technique: fault-injection. Oracle: mmap(2),
/// seccomp(2) -- the filter's `SIGSYS`.
///
/// The helper taken over by its picture maps no new memory it can run: under
/// its own layers new memory mapped to be read and written runs -- its
/// allocator's way, as its work maps --, while its picture mapped to be
/// run ends it by `SIGSYS`. The picture is a program's bytes -- this
/// test's own, on a file system programs run from, so that no `noexec`
/// mount refuses it first. The control: every layer but the filter, where
/// the kernel lets it. Memory made runnable after it was mapped is
/// refused by the filter too, but asked of no kernel until the owner
/// grants `mprotect(2)` its place (mpr-1).
fn the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does()
-> Result<(), Failed> {
    let program = std::fs::File::open(this_binary())
        .map_err(|error| format!("this test's program: {}", atomos_error::said(&error)))?;
    atomos_testkit::runnable::refused("helper", "limits,privileges,access", |layers, word| {
        run_on(&[layers, word], Some(&program))
    })?;
    Ok(())
}

/// Verifies: REQ-FORMAT-47, REQ-PERM-125. Technique: state transition --
/// a GIF asked for twice -- and a fault: a helper by a relative path.
/// Oracle: the client's contract: a refusal is said and the helper kept
/// for the next request; a helper is started only from an absolute path.
fn the_loader_says_a_refusal_and_goes_on_and_refuses_a_helper_by_a_relative_path()
-> Result<(), Failed> {
    let mut loader =
        Loader::start_copied(Path::new(HELPER), GIF).map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(32, 32, NATIVE).expect("a box");
    for _ in 0..2 {
        match loader.frame(request, Timeout::Answer.duration(), LARGEST_FRAME) {
            Err(Error::Refused {
                refusal: Refusal::Unsupported,
            }) => {}
            other => return Err(format!("a GIF: {other:?}").into()),
        }
    }
    drop(loader);
    match Loader::start_copied(Path::new("relative"), GIF) {
        Err(Error::Helper(Failure::Start { .. })) => Ok(()),
        other => Err(format!("a helper by a relative path: {other:?}").into()),
    }
}

/// Verifies: REQ-PERM-124. Technique: fault injection, its picture a
/// sealed copy. Oracle: below.
///
/// The probe's work ends as the helper's program ends it: its answer
/// cannot be sent -- the test's end of the channel takes nothing more --
/// so its work ends, it says why on its standard error, and its filter
/// ends it at its exit. Asserted: ended by `SIGSYS` within a tenth of the
/// strictest timeout ([`at_once`]), and the exact line of its cause. A
/// probe that waited on after its work ended was told as a helper that
/// hangs, the strictest timeout later and without a cause (picturehang,
/// 2026-12-24).
fn the_probe_ends_its_work_as_the_helper_s_program_does() -> Result<(), Failed> {
    let picture = copied(&images::photo_jpeg(64, 48));
    let (mut said, standard_error) = std::io::pipe().expect("a pipe");
    let mut probe = Probe::start_saying(
        &["helper", "work"],
        Some(&picture),
        Some(standard_error.as_fd()),
    );
    drop(standard_error);
    // Shut for reading before the request is sent: the helper's first
    // answer is refused (`EPIPE`), whenever it comes.
    shutdown_reading(&probe.channel).map_err(|error| atomos_error::said(&error))?;
    let request = Request::fitted(32, 32, NATIVE).expect("a box");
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
        "<3>[helper-work-ended] the decode helper's work ended: {}\n",
        atomos_error::said(&Ended::<Malformed>::Unsent(Errno::PIPE.into()))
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

/// Verifies: REQ-PERM-124. Technique: fault injection -- the helper's
/// channel a file, its picture a sealed copy. Oracle: `layers::ended`: its
/// work ends, it says why on its standard error, and its filter ends it at
/// its exit (`SIGSYS`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn a_helper_whose_channel_fails_ends_its_work_and_is_ended_by_its_filter() -> Result<(), Failed> {
    let directory = directory();
    let picture = copied(PNG_SIGNATURE);
    // Its channel a file, not a socket: it is refused as the helper takes
    // what it was handed, before any request is read; the helper says why
    // on its standard error -- a pipe of the test's -- and its exit is a
    // call off its list.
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
        "<3>[helper-work-ended] the decode helper's descriptors could not be taken: {}\n",
        atomos_error::said(&std::io::Error::from(Errno::NOTSOCK))
    );
    if line == expected {
        Ok(())
    } else {
        Err(format!("a helper without a channel said {line:?}, not {expected:?}").into())
    }
}

/// Verifies: REQ-FORMAT-46. Technique: fault injection -- a helper that
/// sleeps, and one that exits at once, each handed a sealed copy. Oracle:
/// the client's contract: a deadline kept and said, an end said with its
/// status.
fn a_helper_that_does_not_answer_or_ends_early_is_said_as_such() -> Result<(), Failed> {
    let directory = directory();
    let script = |name: &str, body: &str| {
        let path = directory.path().join(name);
        atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
        path
    };
    let silent = script("silent", "exec sleep 60");
    let ending = script("ending", "exit 3");
    let request = Request::fitted(32, 32, NATIVE).expect("a box");
    let mut loader =
        Loader::start_copied(&silent, PNG_SIGNATURE).map_err(|error| atomos_error::said(&error))?;
    let started = Instant::now();
    match loader.frame(request, Duration::from_millis(200), LARGEST_FRAME) {
        Err(Error::Helper(Failure::Deadline { within, .. }))
            if within == Duration::from_millis(200) => {}
        other => return Err(format!("a silent helper: {other:?}").into()),
    }
    if started.elapsed() >= Timeout::Answer.duration() {
        return Err("the deadline was not kept".into());
    }
    let mut loader =
        Loader::start_copied(&ending, PNG_SIGNATURE).map_err(|error| atomos_error::said(&error))?;
    match loader.frame(request, Timeout::Answer.duration(), LARGEST_FRAME) {
        Err(Error::Helper(Failure::Ended {
            ending: launch::Ending(ChildStatus::Exited(3)),
            ..
        })) => Ok(()),
        other => Err(format!("an ending helper: {other:?}").into()),
    }
}

/// Verifies: REQ-FORMAT-46. Technique: fault injection -- a probe under the
/// helper's layers that takes the request and says nothing, and one its
/// filter ends. Oracle: CONTRIBUTING.md §5d rule 35: a wait ends at the
/// strictest timeout of the helper's own time, and an end is said at once
/// with its status.
fn a_wait_for_an_answer_finds_a_hanging_helper_by_its_own_time_and_says_an_ended_one()
-> Result<(), Failed> {
    let request = Request::fitted(SCREEN.0, SCREEN.1, NATIVE).expect("a box");
    // A helper that takes the request and says nothing: its own time grows
    // with the clock as it waits, and the wait ends once it reaches the
    // strictest timeout -- however long a busy machine kept it from a
    // processor, which only lengthens the wait.
    let mut silent = Probe::start(&["helper", "silent"], None);
    silent
        .channel
        .send(&request.bytes(), &[])
        .expect("the request");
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

/// `picture` answered for `request` by a helper of this binary under the
/// helper's own confinement: what it said, why it stopped short where it
/// did, and the most memory it held resident (`VmHWM`) once it answered,
/// where it had not ended.
fn answered_confined(
    picture: &[u8],
    request: Request,
) -> (Vec<(Message, usize)>, Option<Short>, Option<u64>) {
    let directory = directory();
    let (_, file) = written(directory.path(), "picture", picture);
    let mut probe = Probe::start(&["helper", "work"], Some(&file));
    let _memory = requested(&probe.channel, &request.bytes());
    let (answer, short) = answer_on(&probe.channel, &mut probe.helper);
    let resident = short.is_none().then(|| peak_resident(probe.helper.pidfd()));
    (answer, short, resident)
}

/// The sixteen-by-sixteen photo, as a PNG carrying `iccp` as its `iCCP`
/// chunk's data where there is one.
fn small_png(iccp: Option<Vec<u8>>) -> Vec<u8> {
    let chunks: Vec<([u8; 4], Vec<u8>)> = iccp.map(|data| (*b"iCCP", data)).into_iter().collect();
    images::png(16, 16, images::RGB, 8, &images::photo(16, 16), &chunks)
}

/// Verifies: REQ-COLOUR-13. Technique: boundary (attack-r74-1's `z400`).
/// Oracle: specification: a PNG whose `iCCP` inflates to 400 MiB is
/// answered, its profile dropped past its bound and said, and the helper
/// held no more memory resident than it does for the same picture without
/// the profile and twice the bound of a profile's bytes -- where `png`
/// inflated the profile within the whole decode's budget of a gibibyte.
fn a_png_profile_inflating_past_its_bound_takes_the_helper_no_more_than_twice_the_bound()
-> Result<(), Failed> {
    let request = Request::fitted(16, 16, Pixels::Finished(Colour::Native)).expect("a box");
    let stream = images::zeros_zlib(400 << 20);
    let bomb = small_png(Some([b"bomb\0\0".as_slice(), &stream].concat()));
    let (plain_answer, plain_short, plain) = answered_confined(&small_png(None), request);
    let (answer, short, bombed) = answered_confined(&bomb, request);
    let (Some(plain), Some(bombed)) = (plain, bombed) else {
        return Err(format!(
            "the plain picture: {plain_answer:?}, {}; the bomb: {answer:?}, {}",
            said_short(plain_short.as_ref()),
            said_short(short.as_ref())
        )
        .into());
    };
    match answer.as_slice() {
        [(Message::Metadata(_), 0), (Message::Frame(header), 0)]
            if header.dropped == Some(Dropped::ProfileBound)
                && header.colour == CodePoints::SRGB => {}
        other => return Err(format!("the bomb: {other:?}").into()),
    }
    let bound = 2 * u64::try_from(MOST_PROFILE_BYTES).expect("a length");
    if bombed > plain + bound {
        return Err(format!(
            "the helper held {bombed} bytes resident for the bomb, {plain} for the picture without \
             it: more than {bound} bytes more"
        )
        .into());
    }
    Ok(())
}

/// The answer to `picture`, asked for `request` of a helper of this binary
/// under the helper's own confinement -- a frame or a refusal -- where it
/// is answered rather than ended by its limits or overrunning its time.
fn answered_within_limits(what: &str, picture: &[u8], request: Request) -> Result<Message, Failed> {
    let (mut answer, short, _) = answered_confined(picture, request);
    match (answer.pop(), short) {
        (Some((message @ (Message::Frame(_) | Message::Refused(_)), _)), None) => Ok(message),
        (last, short) => Err(format!(
            "{what}: {answer:?} then {last:?}, {}",
            said_short(short.as_ref())
        )
        .into()),
    }
}

/// The side of a square picture of the most pixels.
fn largest_side() -> u32 {
    u32::try_from(MOST_PIXELS.isqrt()).expect("a side")
}

/// Verifies: REQ-COLOUR-13. Technique: boundary (codequality-r19-1).
/// Oracle: specification: a PNG of the most pixels, at sixteen bits a
/// sample with alpha -- the largest frame -- under Adobe RGB's profile,
/// asked for whole in its own colours, so converted into Rec. 2020 beside
/// its decoded pixels, is answered with its whole frame in Rec. 2020
/// within the helper's limits: its address space, its memory file and its
/// processor time. A legal picture refused would leave the conversion
/// unrun, so a refusal fails it.
fn the_largest_frame_converted_is_answered_within_the_helper_s_limits() -> Result<(), Failed> {
    let side = largest_side();
    let row = 1 + 8 * u64::from(side);
    let pixels = images::zeros_zlib(row * u64::from(side));
    let mut header = side.to_be_bytes().to_vec();
    header.extend(side.to_be_bytes());
    header.extend([16, images::RGBA, 0, 0, 0]);
    let profile = ColorProfile::new_adobe_rgb().encode().expect("a profile");
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    images::chunk(&mut png, *b"IHDR", &header);
    images::chunk(&mut png, *b"iCCP", &images::iccp(&profile));
    images::chunk(&mut png, *b"IDAT", &pixels);
    images::chunk(&mut png, *b"IEND", &[]);
    match answered_within_limits("the largest frame", &png, the_whole())? {
        Message::Frame(header)
            if (header.width, header.height) == (side, side)
                && header.colour == CodePoints::BT2020_SRGB_TRANSFER =>
        {
            Ok(())
        }
        other => Err(format!("the largest frame: {other:?}").into()),
    }
}

/// The largest profile whose tags the tag table lets the engine read: one
/// `mft2` of three channels in and out, of 120 points a side -- the most
/// that fill [`MOST_PROFILE_BYTES`] -- named by each of the seven tags of
/// a lookup table a profile may carry, under sRGB's header.
fn largest_profile() -> Vec<u8> {
    const NAMES: [&[u8; 4]; 7] = [
        b"A2B0", b"A2B1", b"A2B2", b"B2A0", b"B2A1", b"B2A2", b"gamt",
    ];
    let mut table = b"mft2\0\0\0\0\x03\x03\x78\0".to_vec();
    for row in 0..3 {
        for column in 0..3 {
            let one: i32 = if row == column { 0x1_0000 } else { 0 };
            table.extend(one.to_be_bytes());
        }
    }
    table.extend([0, 2, 0, 2]);
    let ramp = [0, 0, 0xff, 0xff].repeat(3);
    table.extend(&ramp);
    let lattice: Vec<u8> = (0..120 * 120 * 120 * 3)
        .flat_map(|at: u32| u16::try_from(at % 65_536).expect("a value").to_be_bytes())
        .collect();
    table.extend(lattice);
    table.extend(&ramp);
    let at = u32::try_from(132 + 12 * NAMES.len()).expect("an offset");
    let size = u32::try_from(table.len()).expect("a size");
    let mut profile = ColorProfile::new_srgb().encode().expect("a profile")[..128].to_vec();
    profile.extend(u32::try_from(NAMES.len()).expect("a count").to_be_bytes());
    for name in NAMES {
        profile.extend(name);
        profile.extend(at.to_be_bytes());
        profile.extend(size.to_be_bytes());
    }
    profile.extend(table);
    let length = u32::try_from(profile.len()).expect("a length");
    profile[..4].copy_from_slice(&length.to_be_bytes());
    profile
}

/// Verifies: REQ-COLOUR-12. Technique: boundary (codequality-r19-1).
/// Oracle: specification: a PNG carrying the largest profile the tag table
/// lets through -- a lattice of nearly [`MOST_PROFILE_BYTES`] shared by
/// seven tags, each read by the engine -- is answered within the helper's
/// limits.
fn the_largest_profile_a_table_may_fill_is_answered_within_the_helper_s_limits()
-> Result<(), Failed> {
    let profile = largest_profile();
    if profile.len() > MOST_PROFILE_BYTES {
        return Err(format!("the profile is {} bytes", profile.len()).into());
    }
    atomos_colour::Profile::bounded(&profile).map_err(|unusable| atomos_error::said(&unusable))?;
    let png = small_png(Some(images::iccp(&profile)));
    let request = Request::fitted(16, 16, Pixels::Finished(Colour::Native)).expect("a box");
    answered_within_limits("the largest profile", &png, request).map(|_| ())
}

/// A progressive JPEG of four components -- CMYK, as Adobe's segment says
/// -- `side` by `side`, none subsampled, its every coefficient nought: a
/// scan of the DC of all four, each block's one bit, then a scan of the AC
/// of each component, runs of 16,384 blocks each ended at once.
fn progressive_cmyk(side: u32) -> Vec<u8> {
    let mut jpeg = vec![0xff, 0xd8];
    images::segment(&mut jpeg, 0xee, b"Adobe\0\x64\0\0\0\0\0");
    images::segment(&mut jpeg, 0xdb, &[[0].as_slice(), &[1; 64]].concat());
    let [high, low] = u16::try_from(side).expect("a side").to_be_bytes();
    let mut frame = vec![8, high, low, high, low, 4];
    for component in 1..=4 {
        frame.extend([component, 0x11, 0]);
    }
    images::segment(&mut jpeg, 0xc2, &frame);
    // One symbol each, coded by one bit: a DC difference of nought, and an
    // end of 2^14 blocks, its 14 extra bits all nought.
    let mut huffman = vec![0x00, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00];
    huffman.extend([0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xe0]);
    images::segment(&mut jpeg, 0xc4, &huffman);
    let blocks = usize::try_from(side / 8).expect("a count").pow(2);
    images::segment(&mut jpeg, 0xda, &[4, 1, 0, 2, 0, 3, 0, 4, 0, 0, 0, 0]);
    jpeg.resize(jpeg.len() + blocks * 4 / 8, 0);
    for component in 1..=4 {
        images::segment(&mut jpeg, 0xda, &[1, component, 0, 1, 63, 0]);
        jpeg.resize(jpeg.len() + blocks / 16_384 * 15 / 8, 0);
    }
    jpeg.extend([0xff, 0xd9]);
    jpeg
}

/// Verifies: REQ-COLOUR-13. Technique: boundary (codequality-r19-1).
/// Oracle: specification: a progressive CMYK JPEG of the most pixels --
/// its coefficients held whole before the last scan, four components of
/// them, then converted from CMYK -- is answered within the helper's
/// limits, a frame or a refusal.
fn a_progressive_cmyk_jpeg_of_the_most_pixels_is_answered_within_the_helper_s_limits()
-> Result<(), Failed> {
    let jpeg = progressive_cmyk(largest_side());
    let request =
        Request::fitted(SCREEN.0, SCREEN.1, Pixels::Finished(Colour::Native)).expect("a box");
    answered_within_limits("the progressive CMYK JPEG", &jpeg, request).map(|_| ())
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
/// The entry is the process's first thread's, the one that decodes; the
/// metadata reader's thread beside it is counted in
/// [`all_threads_nanoseconds`].
fn processor_nanoseconds(pidfd: BorrowedFd<'_>) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{}/schedstat", process_id(pidfd)))
        .expect("its schedstat");
    let ran = atomos_syscall_process::accounting::Scheduled::said(&stat)
        .expect("its processor time")
        .ran;
    u64::try_from(ran.as_nanos()).expect("nanoseconds of a test's run")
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
    // Its user and system time, in ticks of the clock (USER_HZ).
    let processor = atomos_syscall_process::accounting::Times::said(&stat)
        .expect("its user and system time")
        .processor();
    u64::try_from(processor.as_nanos()).expect("nanoseconds of a test's run")
}

/// The frame of the 24-megapixel photo a screen is shown: the half the
/// transform makes, the largest reduction that holds the screen's fit of
/// 2400 by 1600 either way round, never resized (decision 0421 point 7).
const FIRST_FRAME_SIZE: (u32, u32) = (3000, 2000);

/// What the first frame's decode is asked for: the whole photo, to fill
/// the screen.
fn on_the_screen() -> Wanted {
    Wanted {
        region: None,
        within: Some(SCREEN),
        pixels: NATIVE,
        most: None,
    }
}

/// One first frame of `picture`, the 24-megapixel photo, for a screen, by
/// a helper of this binary under the helper's own confinement: its
/// processor time in nanoseconds, from its start to its frame handed over,
/// the time until the frame's header was read here, and the processor time
/// of all its threads.
fn first_frame(picture: &[u8]) -> (u64, Duration, u64) {
    let (nanoseconds, took, all, _) = first_frame_in(picture, &launch::environment());
    (nanoseconds, took, all)
}

/// [`first_frame`] of a helper started in `environment`, and the most
/// address space the helper had mapped (`VmPeak`), in bytes.
fn first_frame_in(picture: &[u8], environment: &[OsString]) -> (u64, Duration, u64, u64) {
    // Its own copy, made before the clock starts: one shared with an
    // earlier helper would begin where that one's reading ended.
    let picture = copied(picture);
    let started = Instant::now();
    let mut probe = Probe::start_in(&["helper", "work"], Some(&picture), environment);
    let request = Request::fitted(SCREEN.0, SCREEN.1, NATIVE).expect("a box");
    let _memory = requested(&probe.channel, &request.bytes());
    let (answer, short) = answer_on(&probe.channel, &mut probe.helper);
    let took = started.elapsed();
    assert!(
        matches!(answer.as_slice(), [(Message::Metadata(_), 0), (Message::Frame(header), 0)]
            if (header.width, header.height) == FIRST_FRAME_SIZE && header.reduction == 2),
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
    status_bytes(pidfd, "VmPeak:")
}

/// The most memory the process of `pidfd` held resident, in bytes: its
/// `VmHWM`.
fn peak_resident(pidfd: BorrowedFd<'_>) -> u64 {
    status_bytes(pidfd, "VmHWM:")
}

/// The bytes the line of `/proc/<pid>/status` that begins with `field`
/// says, of the process of `pidfd`.
fn status_bytes(pidfd: BorrowedFd<'_>, field: &str) -> u64 {
    let status =
        std::fs::read_to_string(format!("/proc/{}/status", process_id(pidfd))).expect("its status");
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|value| value.trim().strip_suffix(" kB")?.parse::<u64>().ok())
        .map_or_else(|| panic!("its {field}"), |kib| kib << 10)
}

/// Verifies: REQ-FORMAT-58. Technique: performance budget -- the least of
/// nine runs alone on their core, and the overhead against the same decode
/// in this process at the median of every run. Oracle: the budget of
/// `ci/budgets.tsv` (`absolute-picture-first-frame`), measured with the
/// helper's old resize and held now without it ([`BUDGET_NANOSECONDS`]),
/// and [`OVERHEAD_PERCENT`].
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
    let runs = FIRST_FRAME.runs(since, photo, |picture| budget_run(picture));
    let note = judged(&runs, budget::reserved_machine())
        .map_err(|why| format!("{why}: {}", said_runs(&runs)))?;
    println!("{note}: {}", said_runs(&runs));
    Ok(())
}

/// One run of the budget: the processor time of the helper's first frame,
/// in nanoseconds, and that of the same decode in this process beside it
/// -- at the frame's reduction, without any resize, as the helper's.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// The helper's first thread's processor time.
    helper: u64,
    /// The decode's, in the thread that measured the run.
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
/// decode at the frame's reduction in this thread, without any resize.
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
fn budget_run(picture: &[u8]) -> Run {
    let helper = first_frame(picture).0;
    let started = thread_nanoseconds();
    let decoded = decode::decode(Format::Jpeg, picture, on_the_screen()).expect("decoded");
    assert_eq!(
        (decoded.raster.width(), decoded.raster.height()),
        FIRST_FRAME_SIZE
    );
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
/// overhead -- the helper's time in hundredths of the decode beside it,
/// which a busy machine slows alike -- is judged at the median
/// of every run, on any machine, and says whether the median's confidence
/// sequence over them decided it or it is "undecided, judged by its point"
/// (§5d rule 45, decision 0343 as amended 2026-12-28). The absolute budget is judged as every
/// absolute budget is ([`Absolute::judged_where`]): by the least time of
/// the runs alone on their core, nine of them, as what the machine's other
/// work does to the helper's processor time -- its core's other thread, the
/// cache and memory all processors share, their clock -- only adds to it;
/// over the limit, it fails only on the machine reserved for the budgets,
/// as on a shared one other cores' work slows even nine runs alone over it
/// (2 of 300 tests at a heavy load, measurement 0427).
fn judged(runs: &[Held<Run>], reserved: bool) -> Result<String, String> {
    let overheads: Vec<i64> = runs
        .iter()
        .map(|run| i64::try_from(overhead(&run.value)).unwrap_or(i64::MAX))
        .collect();
    let overhead = Sample::of_integers(&overheads)
        .expect("a run or more")
        .median();
    let how = BudgetSequence::of_integer_set(
        Level::MEDIAN,
        i64::try_from(OVERHEAD_PERCENT).expect("a bound within i64"),
        &overheads,
    )
    .said();
    if overhead > f64::from(u32::try_from(OVERHEAD_PERCENT).expect("a bound within u32")) {
        return Err(format!(
            "the first frame took {overhead} hundredths of the decode beside it at the median of \
             {} runs, over the bound of {OVERHEAD_PERCENT}, {how}",
            runs.len()
        ));
    }
    let helper: Vec<Held<u64>> = runs.iter().map(|run| run.map(|run| run.helper)).collect();
    let absolute = FIRST_FRAME
        .judged_where(&helper, reserved)
        .map_err(|error| atomos_error::said(&error))?;
    Ok(format!(
        "{absolute}; its overhead, {overhead} hundredths, within {OVERHEAD_PERCENT}, {how}"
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
    // overhead beside it, on every run. Nine runs never decide a median:
    // each is said undecided, judged by its point.
    let within = vec![run(BUDGET_NANOSECONDS, OVERHEAD_PERCENT, true); FIRST_FRAME.count.alone];
    let judged_within = judged(&within, true)?;
    if !judged_within.starts_with(&format!(
        "absolute budget judged on {0} of {0} runs, those alone on their core: the first frame \
         took {BUDGET_NANOSECONDS} ns at the least, within {BUDGET_NANOSECONDS} ns, undecided, \
         judged by its point; ",
        FIRST_FRAME.count.alone
    )) || !judged_within.ends_with(&format!(
        "its overhead, {OVERHEAD_PERCENT} hundredths, within {OVERHEAD_PERCENT}, undecided, \
         judged by its point"
    )) {
        return Err(format!("nine runs alone within: {judged_within}").into());
    }
    // Ten runs whose overhead is all within decide its median.
    let decided = judged(&[run(BUDGET_NANOSECONDS, 120, true); 10], true)?;
    if !decided.ends_with(&format!(
        "its overhead, 120 hundredths, within {OVERHEAD_PERCENT}, decided by its 99 % confidence \
         sequence"
    )) {
        return Err(format!("ten runs alone within: {decided}").into());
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
                && overhead.ends_with(&format!(
                    "over the bound of {OVERHEAD_PERCENT}, undecided, judged by its point"
                ))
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
    println!("photo: 6000 by 4000, {} bytes", photo().len());
    let runs = 31;
    let mut processor = Vec::new();
    let mut wall = Vec::new();
    let mut all = Vec::new();
    for _ in 0..runs {
        let (nanoseconds, took, threads) = first_frame(photo());
        processor.push(nanoseconds);
        wall.push(u64::try_from(took.as_nanos()).unwrap_or(u64::MAX));
        all.push(threads);
    }
    let [processor, wall, all] = [processor, wall, all].map(|times| of_integers(&times));
    let p95 = |sample: &Sample| sample.quantile_rounded(Level::percent::<95>());
    println!(
        "first frame for {}x{}: processor p50 {} p95 {} max {} ns; to its header p50 {} p95 {} \
         ns; all its threads p50 {} p95 {} ns; load {:.2} per processor",
        SCREEN.0,
        SCREEN.1,
        processor.median_rounded(),
        p95(&processor),
        processor.most_rounded(),
        wall.median_rounded(),
        p95(&wall),
        all.median_rounded(),
        p95(&all),
        load_per_processor(),
    );
    the_parts_measured();
    the_frame_s_accuracy_measured();
    the_arenas_measured();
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
            let (nanoseconds, _, _, peak) = first_frame_in(photo(), environment);
            peaks.push(peak);
            processor.push(nanoseconds);
        }
        let peaks = of_integers(&peaks);
        let processor = of_integers(&processor);
        println!(
            "arenas {name}: the helper's peak address space p50 {} MiB (least {}, most {}); \
             processor p50 {} ns; load {:.2} per processor",
            peaks.median_rounded() >> 20,
            peaks.least_rounded() >> 20,
            peaks.most_rounded() >> 20,
            processor.median_rounded(),
            load_per_processor(),
        );
    }
}

/// The median of fifteen runs of `body`, in nanoseconds of the clock, each
/// handed what `made` makes for it outside the time.
fn median_of_fifteen<T>(made: &dyn Fn() -> T, body: &dyn Fn(T)) -> i64 {
    let times: Vec<u64> = (0..15)
        .map(|_| {
            let input = made();
            let started = Instant::now();
            body(input);
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
        })
        .collect();
    of_integers(&times).median_rounded()
}

/// The sample of `values` ([`Sample`], the one definition of a median),
/// each beyond `i64` its end.
fn of_integers(values: &[u64]) -> Sample {
    let values: Vec<i64> = values
        .iter()
        .map(|&value| i64::try_from(value).unwrap_or(i64::MAX))
        .collect();
    Sample::of_integers(&values).expect("a value or more")
}

/// The helper's work in parts, in this process: the decode at the scale
/// the frame takes -- a half of the photo -- and whole; the metadata read;
/// the whole answer, in the photo's own space and in Display P3; and the
/// frame written into its memory. The medians of fifteen.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_parts_measured() {
    let scaled = decode::decode(Format::Jpeg, photo(), on_the_screen()).expect("decoded");
    assert_eq!(
        (scaled.raster.width(), scaled.raster.height()),
        FIRST_FRAME_SIZE
    );
    let whole_picture = Wanted {
        region: None,
        within: None,
        pixels: NATIVE,
        most: None,
    };
    let nothing = || ();
    let decode_scaled = median_of_fifteen(&nothing, &|()| {
        decode::decode(Format::Jpeg, photo(), on_the_screen()).expect("decoded");
    });
    let decode_whole = median_of_fifteen(&nothing, &|()| {
        decode::decode(Format::Jpeg, photo(), whole_picture).expect("decoded");
    });
    println!("decode at a half: {decode_scaled} ns; whole: {decode_whole} ns");
    let native = Request::fitted(SCREEN.0, SCREEN.1, NATIVE).expect("a box");
    let wide = Request::fitted(
        SCREEN.0,
        SCREEN.1,
        Pixels::Finished(Colour::Into(CodePoints::DISPLAY_P3)),
    )
    .expect("a box");
    let read = median_of_fifteen(&nothing, &|()| {
        assert!(Record::read(photo()).is_ok());
    });
    let answered = median_of_fifteen(&nothing, &|()| {
        assert_eq!(
            answer(photo(), native).expect("answered").header.width,
            FIRST_FRAME_SIZE.0
        );
    });
    let answered_wide = median_of_fifteen(&nothing, &|()| {
        assert_eq!(
            answer(photo(), wide).expect("answered").header.width,
            FIRST_FRAME_SIZE.0
        );
    });
    let frame = vec![0x55; 3000 * 2000 * 3];
    let written = median_of_fifteen(&frames::memory, &|memory| {
        memory::written(&memory, &frame).expect("written");
    });
    println!(
        "metadata read: {read} ns; answer: {answered} ns; answer in Display P3: {answered_wide} \
         ns; frame written into its memory: {written} ns"
    );
}

/// How far the frame the helper makes lies from the reference -- the
/// picture decoded whole and averaged in linear light over each block its
/// reduction takes to a pixel -- in CIEDE2000: for the photo, and for its
/// worst case, columns of black and white one pixel wide, whose light the
/// reduced inverse DCT averages as code values. Until decision 0421 the
/// reference was the whole decode resized to the screen's fit, which the
/// helper then made too.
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
    let request = Request::fitted(SCREEN.0, SCREEN.1, NATIVE).expect("a box");
    let whole_picture = Wanted {
        region: None,
        within: None,
        pixels: NATIVE,
        most: None,
    };
    for (name, picture) in [("the photo", photo()), ("the columns", columns.as_slice())] {
        let made = answer(picture, request).expect("answered");
        let header = made.header;
        let (width, height, reduction) = (header.width, header.height, header.reduction);
        let whole = decode::decode(Format::Jpeg, picture, whole_picture).expect("decoded");
        let reference = difference::averaged_in_linear_light(
            &whole.raster.packed_bytes(),
            whole.raster.width(),
            whole.raster.height(),
            u32::from(reduction),
        );
        let (mean, largest) = difference::differences(&reference, &made.pixels);
        println!(
            "{name}, {width} by {height}, 1 in {reduction}: CIEDE2000 from the whole decode \
             averaged in linear light, mean {mean:.3}, largest {largest:.3}"
        );
    }
}
