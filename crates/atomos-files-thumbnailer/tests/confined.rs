// SPDX-License-Identifier: GPL-3.0-or-later

//! The thumbnailer's list of system calls, the trace of its reference work,
//! and what its confinement refuses (decision 0139, rules R22.52).
//!
//! The helper of these tests is this binary itself, started as the probe:
//! its `main` takes its descriptors as the
//! thumbnailer does, lays the layers it is told -- the thumbnailer's own
//! (`atomos_files_thumbnailer::confine`), the same with a list of every call
//! for the trace, or some of them -- and then does the thumbnailer's work
//! (`atomos_files_thumbnailer::work`) and, once that has ended, ends as the
//! thumbnailer's program does; or it makes an attack, says what came of it
//! on its channel and waits there until the test ends it. Each breaker runs
//! its attack under the layer that refuses it and, as its control, without
//! that layer, where it succeeds.
//!
//! The list is `data/system-calls`, compiled into the thumbnailer:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work,
//! and a call the work starts to make that the list does not hold fails
//! [`the_list_is_the_trace_of_the_work`] until it is.

mod common;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, forbid_privileges, limit_resources, restrict_access, restrict_system_calls,
};
use atomos_confinement::runnable::Asked;
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_files_thumbnailer::{LIMITS, given, system_calls, work};
use atomos_files_thumbnailer_interface::{self as protocol, Answer, Refusal, Request};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;

use common::images;

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The list's file, which a blessed run writes.
const LIST_FILE: &str = "data/system-calls";

/// The size the reference work asks for.
const SIZE: u32 = 256;

fn main() -> ExitCode {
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
            "the_probe_ends_its_work_as_the_thumbnailer_s_program_does",
            the_probe_ends_its_work_as_the_thumbnailer_s_program_does,
        ),
        Trial::test(
            "landlock_refuses_the_helper_a_file_and_without_it_the_file_opens",
            landlock_refuses_the_helper_a_file_and_without_it_the_file_opens,
        ),
        Trial::test(
            "the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs",
            the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs,
        ),
        Trial::test(
            "the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does",
            the_filter_lets_the_helper_map_no_memory_it_can_run_and_without_it_the_kernel_does,
        ),
        Trial::test(
            "the_helper_ends_at_its_processor_time_and_without_the_limit_goes_on",
            the_helper_ends_at_its_processor_time_and_without_the_limit_goes_on,
        ),
        Trial::test(
            "a_spin_of_a_size_that_is_no_number_is_refused_at_once",
            a_spin_of_a_size_that_is_no_number_is_refused_at_once,
        ),
    ];
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

// ---------------------------------------------------------------------------
// The probe: the thumbnailer, in this binary.
// ---------------------------------------------------------------------------

/// The probe's work: `arguments` are the layers -- `helper` (the
/// thumbnailer's own), `traced` (its limits, and a list of every call), or
/// some of `limits`, `privileges`, `access` and `calls` (its list) -- and
/// what to do: `work` (the thumbnailer's, ended as its program ends it),
/// `ready` (say so), `open` (a
/// file), `spin` (until that many seconds of processor time are used, or
/// until it is ended where no number is given; a size that is no number is
/// refused at once, said as `unknown size`), or a mapping by its word
/// (`atomos_confinement::runnable::Asked`; `executable` maps its image).
/// Never returns: it waits on its channel until it is ended, or, its work
/// ended, ends as the thumbnailer does.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    let Ok(mut given) = given() else {
        std::process::exit(90)
    };
    let said = match lay(argument(0)) {
        Err(error) => Some(format!("layer {}", atomos_error::said(&error))),
        Ok(()) => match argument(1) {
            // The thumbnailer's work and its end, as its program has them
            // (`src/main.rs`): why the work ended is said on standard
            // error, then its exit is a call off its list, at which its
            // filter ends it -- told to the test as the thumbnailer's end,
            // at once and with its cause, never waited out as one that
            // hangs. Its descriptors are held to the exit, as the
            // program holds them.
            "work" => {
                let mut given = Ok(given);
                work(&mut given);
                std::process::exit(0);
            }
            "ready" => Some("ok".to_owned()),
            "open" => Some(match std::fs::File::open("/etc/hostname") {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
            }),
            "spin" => Some(match argument(2) {
                "" => spun(u64::MAX),
                given => given
                    .parse()
                    .map_or_else(|_| format!("unknown size {given:?}"), spun),
            }),
            // What it says is what came of the mapping
            // (`atomos_confinement::runnable`): what the kernel made, or
            // why it refused it.
            word => Some(Asked::named(word).map_or_else(
                || format!("unknown action {word:?}"),
                |asked| asked.said(Some(given.image.as_fd())),
            )),
        },
    };
    if let Some(said) = said {
        let _ = given.channel.write_all(format!("{said}\n").as_bytes());
    }
    loop {
        if matches!(given.channel.read(&mut [0; 1]), Ok(0) | Err(_)) {
            std::process::exit(0);
        }
    }
}

/// Spins until `seconds` of processor time are used -- for good where
/// they are `u64::MAX`, until the probe is ended -- and says so.
fn spun(seconds: u64) -> String {
    let mut turns = 0_u64;
    while processor_seconds() < seconds {
        turns = std::hint::black_box(turns.wrapping_add(1));
    }
    "ok".to_owned()
}

/// The layers named, laid in their order.
fn lay(layers: &str) -> Result<(), layers::Error> {
    match layers {
        "helper" => {
            atomos_files_thumbnailer::confine();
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

/// The probe's arguments and descriptors: `arguments` after its first, its
/// channel as descriptor 1, the test's standard error as 2, and `image`
/// as 0 where there is one.
struct Started<'a> {
    arguments: Vec<&'a OsStr>,
    theirs: &'a UnixStream,
    image: Option<&'a std::fs::File>,
    standard_error: std::io::Stderr,
    said: Option<BorrowedFd<'a>>,
    environment: Vec<OsString>,
}

impl<'a> Started<'a> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the helper inherits the test's standard error for its journal line; nothing is written to it here (CONTRIBUTING.md §6b)"
    )]
    fn of(
        arguments: &'a [&'a str],
        theirs: &'a UnixStream,
        image: Option<&'a std::fs::File>,
    ) -> Self {
        let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
        all.extend(arguments.iter().map(OsStr::new));
        Self {
            arguments: all,
            theirs,
            image,
            standard_error: std::io::stderr(),
            said: None,
            environment: environment(),
        }
    }

    /// The same, its standard error `said` in place of the test's own.
    fn saying(self, said: BorrowedFd<'a>) -> Self {
        Self {
            said: Some(said),
            ..self
        }
    }

    fn with<T>(&self, then: impl FnOnce(&Program<'_>) -> T) -> T {
        let environment: Vec<&OsStr> = self.environment.iter().map(OsString::as_os_str).collect();
        let said = self.said.unwrap_or_else(|| self.standard_error.as_fd());
        let mut descriptors: Vec<(BorrowedFd<'_>, RawFd)> =
            vec![(self.theirs.as_fd(), 1), (said, 2)];
        descriptors.extend(self.image.map(|image| (image.as_fd(), 0)));
        let binary = this_binary();
        then(&Program {
            path: &binary,
            arguments: &self.arguments,
            descriptors: &descriptors,
            environment: &environment,
        })
    }
}

/// A probe started with `arguments`, its channel the test's.
struct Probe {
    helper: Helper,
    channel: UnixStream,
}

impl Probe {
    fn start(arguments: &[&str]) -> Self {
        Self::start_on(arguments, None)
    }

    /// The same, `image` its descriptor 0 where there is one.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
    )]
    fn start_on(arguments: &[&str], image: Option<&std::fs::File>) -> Self {
        let (channel, theirs) = UnixStream::pair().expect("a channel");
        let helper = Started::of(arguments, &theirs, image)
            .with(Helper::start)
            .unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
        Self { helper, channel }
    }

    /// What it said, within the strictest timeout: `None` where it ended
    /// without a word.
    fn said(&mut self) -> Option<String> {
        let mut channel = self.channel.try_clone().expect("a copy");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = Vec::new();
            let mut byte = [0_u8; 1];
            while matches!(channel.read(&mut byte), Ok(1)) && byte[0] != b'\n' {
                line.push(byte[0]);
            }
            let _ = sender
                .send((!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned()));
        });
        let Ok(said) = receiver.recv_timeout(Timeout::Answer.duration()) else {
            let ended = self.helper.end();
            panic!(
                "the probe said nothing within {:?}: {ended:?}",
                Timeout::Answer.duration()
            )
        };
        said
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

/// The probe run with `arguments` to its end, `image` its descriptor 0
/// where there is one: what it said, and how it ended.
fn run_on(arguments: &[&str], image: Option<&std::fs::File>) -> (Option<String>, ChildStatus) {
    let mut probe = Probe::start_on(arguments, image);
    let said = probe.said();
    probe.helper.end().expect("ended");
    (said, probe.ended())
}

/// The whole answer the thumbnailer writes on `channel`, or what came
/// before it closed.
fn answer_on(channel: &mut UnixStream) -> Vec<u8> {
    let mut answer = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        match protocol::answer_length(&answer) {
            Ok(Some(length)) if length <= answer.len() => return answer,
            Err(_) => return answer,
            _ => {}
        }
        match channel.read(&mut byte) {
            Ok(1) => answer.push(byte[0]),
            _ => return answer,
        }
    }
}

/// The reference work: each image the thumbnailer is handed, and what it
/// answers -- a thumbnail of each format, a photo turned by its EXIF in
/// each and one by its XMP, one at the limit of pixels, and a refusal of each kind the work
/// reaches, a palette not of whole entries among them.
fn reference() -> Vec<(&'static str, Vec<u8>, Option<Refusal>)> {
    let png = images::png(1600, 1200);
    let jpeg = images::jpeg(1600, 1200);
    vec![
        ("a PNG", png.clone(), None),
        ("a JPEG", jpeg.clone(), None),
        (
            "a JPEG turned by its EXIF",
            images::with_exif(&jpeg, &images::exif(false, 6)),
            None,
        ),
        (
            "a PNG turned by its eXIf chunk",
            images::with_exif_chunk(&png, &images::exif(true, 8)),
            None,
        ),
        (
            "a JPEG turned by its XMP",
            images::with_xmp(&jpeg, &images::xmp(6)),
            None,
        ),
        (
            "an indexed PNG whose palette is not whole entries",
            images::indexed(&[255; 11]),
            Some(Refusal::Corrupt),
        ),
        (
            "a PNG at the limit of pixels",
            images::grey_png(16384, 8192),
            None,
        ),
        (
            "a PNG cut short",
            images::cut(&png, png.len() / 2),
            Some(Refusal::Corrupt),
        ),
        (
            "a PNG with a broken header",
            images::broken(&png),
            Some(Refusal::Corrupt),
        ),
        (
            "a JPEG of too many pixels",
            images::declaring(&jpeg, 60000, 60000),
            Some(Refusal::TooManyPixels),
        ),
        (
            "a GIF",
            b"GIF89a\x01\x00\x01\x00".to_vec(),
            Some(Refusal::Unsupported),
        ),
    ]
}

/// The calls the probe made once confined, doing the work on `image`;
/// what it answered.
fn traced_work(image: &std::fs::File) -> Result<(Vec<SystemCall>, Vec<u8>), Failed> {
    let (mut channel, theirs) = UnixStream::pair().expect("a channel");
    let mut traced = Started::of(&["traced", "work"], &theirs, Some(image))
        .with(trace::traced)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    channel
        .write_all(&Request::new(SIZE).expect("a size").bytes())
        .expect("the request");
    let answer = answer_on(&mut channel);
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
    Ok((after, answer))
}

fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let mut made = BTreeSet::new();
    for (what, bytes, refused) in reference() {
        let path = directory.path().join("image");
        std::fs::write(&path, &bytes).expect("the image written");
        let image = std::fs::File::open(&path).expect("the image opened");
        let (after, answer) = traced_work(&image)?;
        let answered = protocol::read(&answer);
        let expected = match (&answered, refused) {
            (Ok(Answer::Made(_)), None) => true,
            (Ok(Answer::Refused(refusal)), Some(expected)) => *refusal == expected,
            _ => false,
        };
        if !expected {
            let answered = answered.map(|answer| match answer {
                Answer::Made(made) => format!("a thumbnail of {} by {}", made.width, made.height),
                Answer::Refused(refusal) => refusal.to_string(),
            });
            return Err(format!("{what}: answered {answered:?}, not {refused:?}").into());
        }
        made.extend(after);
    }
    let made: Vec<SystemCall> = made.into_iter().collect();
    // The list compiled into the thumbnailer, whose margin the list made
    // again from the trace keeps.
    let list = AllowList::read(atomos_files_thumbnailer::SYSTEM_CALLS)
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

/// How soon a thumbnailer whose work ended is ended by its filter: a tenth
/// of the strictest timeout -- its end takes a line and a call, and a
/// probe that waits on reaches the whole timeout.
fn at_once() -> Duration {
    Timeout::Answer.duration() / 10
}

/// The probe's work ends as the thumbnailer's program ends it: its answer
/// cannot be written -- the test's end of the channel is shut for reading
/// before the request goes, so the write is refused (`EPIPE`) whenever it
/// comes -- so its work ends, it says why on its standard error, and its
/// filter ends it at its exit. Asserted: ended by `SIGSYS` within
/// [`at_once`], and the exact line of its cause. A probe that waited on
/// after its work ended was told as one that hangs, the strictest timeout
/// later and without a cause (picturehang, 2026-12-24).
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the helper by the launcher itself with descriptors of its choosing, as the case it makes needs and the one start of a helper never does (decision 0350)"
)]
fn the_probe_ends_its_work_as_the_thumbnailer_s_program_does() -> Result<(), Failed> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let path = directory.path().join("image");
    std::fs::write(&path, images::png(64, 48)).expect("the image written");
    let image = std::fs::File::open(&path).expect("the image opened");
    let (mut said, standard_error) = std::io::pipe().expect("a pipe");
    let (mut channel, theirs) = UnixStream::pair().expect("a channel");
    let mut helper = Started::of(&["helper", "work"], &theirs, Some(&image))
        .saying(standard_error.as_fd())
        .with(Helper::start)
        .map_err(|error| atomos_error::said(&error))?;
    drop(standard_error);
    drop(theirs);
    channel
        .shutdown(std::net::Shutdown::Read)
        .map_err(|error| atomos_error::said(&error))?;
    channel
        .write_all(&Request::new(SIZE).expect("a size").bytes())
        .expect("the request");
    let ended = helper.wait_within(at_once());
    if !matches!(ended, Ok(Some(ChildStatus::Killed(Signal::SYS)))) {
        let _ = helper.end();
        return Err(format!(
            "a probe whose answer could not be written, within {:?}: {ended:?}",
            at_once()
        )
        .into());
    }
    drop(helper);
    let mut line = String::new();
    said.read_to_string(&mut line).expect("its standard error");
    let expected = format!(
        "<3>[helper-work-ended] the thumbnailer's work ended: {}\n",
        std::io::Error::from(Errno::PIPE)
    );
    if line == expected {
        Ok(())
    } else {
        Err(
            format!("a probe whose answer could not be written said {line:?}, not {expected:?}")
                .into(),
        )
    }
}

fn the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs()
-> Result<(), Failed> {
    for layers in ["privileges,calls", "helper"] {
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
/// The helper taken over by its image maps no new memory it can run: under its
/// own layers new memory mapped to be read and written runs -- its
/// allocator's way, as its work maps --, while its image mapped to be
/// run ends it by `SIGSYS`. The image is a program's bytes -- this test's
/// own, on a file system programs run from, so that no `noexec` mount
/// refuses it first. The control: every layer but the filter, where the
/// kernel lets it. Memory made runnable after it was mapped is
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

fn the_helper_ends_at_its_processor_time_and_without_the_limit_goes_on() -> Result<(), Failed> {
    // Under the limit it spins until it is ended, never for a sized
    // while: its own count of its time, read from /proc, may pass a size
    // before the kernel's limit ends it, and it would answer "ok" under a
    // limit that works (seen under coverage, 2026-12-21).
    let beyond = (LIMITS.processor_seconds + 1).to_string();
    let mut probe = Probe::start(&["limits", "spin"]);
    let said = probe.said();
    let ended = probe.ended();
    if said.is_some() || ended != ChildStatus::Killed(Signal::KILL) {
        return Err(format!("a helper beyond its time: {said:?}, {ended:?}").into());
    }
    let (said, _) = run(&["privileges", "spin", &beyond]);
    if said.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {said:?}").into());
    }
    Ok(())
}

/// The probe's own contract, which the processor-time test leans on: a
/// size that is no number is refused at once, never taken for "until
/// ended", which would leave a control spinning until the test's answer
/// timed out with nothing said of the size.
fn a_spin_of_a_size_that_is_no_number_is_refused_at_once() -> Result<(), Failed> {
    for given in ["5s", "-1", "1.5"] {
        let (said, _) = run(&["privileges", "spin", given]);
        let refused = format!("unknown size {given:?}");
        if said.as_deref() != Some(refused.as_str()) {
            return Err(format!("a spin of {given:?} said {said:?}").into());
        }
    }
    Ok(())
}
