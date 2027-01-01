// SPDX-License-Identifier: Apache-2.0

//! The copy's helper: its list of system calls, the trace of its
//! reference work, and what its confinement refuses (decisions 0139 and
//! 0335, rules R22.52).
//!
//! The helper of these tests is this binary itself, started as the probe:
//! its `main` takes its descriptors as the helper does
//! ([`running::given`]), lays the layers it is told -- the helper's own
//! ([`running::confine`]), the same with a list of every call for the
//! trace, or some of them -- and then does the helper's work
//! ([`running::serve`]) or an attack, says what came of it on its channel
//! and waits there until the test ends it. Each breaker runs its attack
//! under the layer that refuses it and, as its control, without that
//! layer, where it succeeds.
//!
//! The list is `data/copy-system-calls`, compiled into the helper:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work,
//! and a call the work starts to make that the list does not hold fails
//! [`the_list_is_the_trace_of_the_work`] until it is.

mod common;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_confinement::channel::{self as framed, Channel, Messages as _, Serving as _};
use atomos_confinement::launch::{self, Helper, Program};
use atomos_confinement::layers::{
    self, Confinement, forbid_privileges, limit_resources, restrict_access, restrict_system_calls,
};
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_operations::copying::{End, Settings};
use atomos_operations::journal::{Boot, Outcome, Owner, Record};
use atomos_operations::journal_store::Journals;
use atomos_operations::proof;
use atomos_operations::running::{
    self, DESTINATION, LIMITS, Operation, Order, Ran, Report, Reports, Request,
};
use atomos_operations::work::{Conflict, Work};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{AtFlags, Mode, OFlags};
use atomos_syscall::io::{COUNTED, INHERITED_START};
use atomos_syscall::landlock::AccessFs;
use atomos_syscall::net::{RecvFlags, recvmsg};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::Signal;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;
use tempfile::TempDir;

use common::places::{directory, opened};

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The list's file, which a blessed run writes.
const LIST_FILE: &str = "data/copy-system-calls";

/// A file's name a panic's message holds, which must not reach the
/// service.
const SECRET: &str = "a-person-s-secret-file.txt";

/// The probe's file beneath the source folder it is handed.
const BENEATH: &str = "probe-file";

/// The file staged in the destination the probe is handed.
const STAGED: &str = "staged";

const BOOT: Boot = Boot([5; 16]);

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
            "landlock_grants_the_helper_its_folders_alone_and_without_it_more_opens",
            landlock_grants_the_helper_its_folders_alone_and_without_it_more_opens,
        ),
        Trial::test(
            "the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs",
            the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs,
        ),
        Trial::test(
            "the_helper_maps_no_more_than_its_limit_and_without_it_more",
            the_helper_maps_no_more_than_its_limit_and_without_it_more,
        ),
        Trial::test(
            "a_helper_handed_no_request_or_no_folders_ends_its_work_at_once",
            a_helper_handed_no_request_or_no_folders_ends_its_work_at_once,
        ),
        Trial::test(
            "a_panic_ends_the_helper_and_sends_nothing_on_its_channel",
            a_panic_ends_the_helper_and_sends_nothing_on_its_channel,
        ),
        Trial::test(
            "folders_in_folders_and_a_file_over_its_name_are_copied_by_the_helper_without_refer",
            folders_in_folders_and_a_file_over_its_name_are_copied_by_the_helper_without_refer,
        ),
    ];
    atomos_test_harness::main(Threads::Asked, |_| tests)
}

// ---------------------------------------------------------------------------
// The probe: the copy's helper, in this binary.
// ---------------------------------------------------------------------------

/// The probe's work: `arguments` are the layers -- `helper` (the helper's
/// own, where the app proved all a copy does), `helper-files` (the same,
/// where it proved its file proof's rights alone), `traced` (its limits
/// and grants, and a list of every call), or some of `limits`,
/// `privileges`, `access` (its grants), `uncut` (its grants for a run
/// that goes on from no file's middle), `files` (its grants where the app
/// proved its file proof's rights alone), `cleaning` (the grants of a
/// helper that removes what an ended work staged) and `calls` (its list)
/// --, what to do -- `work` (the helper's), `ready` (say so), `open` (a
/// file outside its folders), `beneath` (read a file in the source folder
/// it was handed), `write` (make a file there), `make` (make a file in the
/// destination), `cut` (make one there and cut it), `folder` (make a
/// folder there), `remove` (remove the file staged there), `socket` (make
/// one) or `map` (take 2 GiB of addresses) -- and how many folders it was
/// handed. Never returns: it waits on its channel until it is ended.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    let count = argument(2).parse().unwrap_or(0);
    let Ok(mut given) = running::given(count) else {
        std::process::exit(90)
    };
    let said = match lay(argument(0), &given) {
        Err(error) => Some(format!("layer {}", atomos_error::said(&error))),
        Ok(()) => match argument(1) {
            "work" => running::serve(&mut given, Operation::Copy, DESTINATION),
            "ready" => Some("ok".to_owned()),
            "open" => Some(outcome(File::open("/etc/hostname").map(drop))),
            "beneath" => Some(outcome(
                atomos_syscall::fs::openat(
                    &given.further[1],
                    BENEATH,
                    OFlags::RDONLY,
                    Mode::empty(),
                )
                .map(drop)
                .map_err(std::io::Error::from),
            )),
            "write" => Some(outcome(
                atomos_syscall::fs::openat(
                    &given.further[1],
                    "written",
                    OFlags::WRONLY | OFlags::CREATE,
                    Mode::from_bits_truncate(0o600),
                )
                .map(drop)
                .map_err(std::io::Error::from),
            )),
            "make" => Some(outcome(
                atomos_syscall::fs::openat(
                    &given.further[0],
                    "made",
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                    Mode::from_bits_truncate(0o600),
                )
                .map(drop)
                .map_err(std::io::Error::from),
            )),
            "cut" => Some(outcome(
                atomos_syscall::fs::openat(
                    &given.further[0],
                    "cut",
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                    Mode::from_bits_truncate(0o600),
                )
                .map_err(std::io::Error::from)
                .and_then(|made| File::from(made).set_len(3)),
            )),
            "folder" => Some(outcome(
                atomos_syscall::fs::mkdirat(
                    &given.further[0],
                    "folder",
                    Mode::from_bits_truncate(0o700),
                )
                .map_err(std::io::Error::from),
            )),
            "remove" => Some(outcome(
                atomos_syscall::fs::unlinkat(&given.further[0], STAGED, AtFlags::empty())
                    .map_err(std::io::Error::from),
            )),
            "socket" => Some(outcome(
                std::os::unix::net::UnixDatagram::unbound().map(drop),
            )),
            "map" => Some(match Vec::<u8>::new().try_reserve_exact(2 << 30) {
                Ok(()) => "ok".to_owned(),
                Err(_) => "refused".to_owned(),
            }),
            "panic" => panic!("the probe broke reading {SECRET}"),
            other => Some(format!("unknown action {other:?}")),
        },
    };
    if let Some(said) = said {
        let _ = given.channel.answer(said.as_bytes(), &[]);
    }
    let mut buffer = [0; 64];
    loop {
        if matches!(given.channel.request(&mut buffer), Ok(None) | Err(_)) {
            std::process::exit(0);
        }
    }
}

/// What came of an attack: `ok`, or the error number it was refused with.
fn outcome(done: Result<(), std::io::Error>) -> String {
    match done {
        Ok(()) => "ok".to_owned(),
        Err(error) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
    }
}

/// The layers named, laid in their order.
fn lay(layers: &str, given: &atomos_confinement::helper::Given) -> Result<(), layers::Error> {
    match layers {
        "helper" => {
            running::confine(given, Operation::Copy, DESTINATION);
            Ok(())
        }
        "helper-files" => {
            running::confine(given, Operation::Copy, proof::LISTING | proof::FILE);
            Ok(())
        }
        "traced" => {
            layers::confine(&Confinement {
                limits: LIMITS,
                system_calls: &AllowList::traced_run(),
                beneath: &running::grants(&given.further, Operation::Copy, DESTINATION),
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
                restrict_access(&running::grants(
                    &given.further,
                    Operation::Copy,
                    DESTINATION,
                ))?;
            }
            if named.contains(&"uncut") {
                // What a run is granted whose journal says no file is gone
                // on with from its middle (`running::granted`, whose own
                // tests hold it).
                restrict_access(&running::grants(
                    &given.further,
                    Operation::Copy,
                    DESTINATION.difference(AccessFs::TRUNCATE),
                ))?;
            }
            if named.contains(&"files") {
                restrict_access(&running::grants(
                    &given.further,
                    Operation::Copy,
                    proof::LISTING | proof::FILE,
                ))?;
            }
            if named.contains(&"cleaning") {
                restrict_access(&running::grants(
                    &given.further,
                    Operation::Clean,
                    AccessFs::all(),
                ))?;
            }
            if named.contains(&"calls") {
                restrict_system_calls(&running::system_calls())?;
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

/// What the probe is handed beside its channel and standard error: its
/// journal, and its folders, the destination first.
struct Handed {
    journal: File,
    folders: Vec<OwnedFd>,
}

impl Handed {
    /// The probe started with `arguments` and these descriptors, its
    /// channel `theirs`, by `start`.
    #[expect(
        clippy::disallowed_methods,
        reason = "the probe inherits the test's standard error as its descriptor 2, as every helper inherits its parent's; nothing is written to it here (CONTRIBUTING.md \u{a7}6b)"
    )]
    fn start<T>(
        &self,
        arguments: &[&str],
        theirs: &OwnedFd,
        start: impl FnOnce(&Program<'_>) -> T,
    ) -> T {
        let count = self.folders.len().to_string();
        let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
        all.extend(arguments.iter().map(OsStr::new));
        all.push(OsStr::new(&count));
        // Handed and counted as the service hands and counts them, by the
        // one map of every helper (`atomos_confinement::parent`): the
        // journal its input, its channel, standard error, the folders.
        let standard_error = std::io::stderr();
        let mut descriptors: Vec<(BorrowedFd<'_>, RawFd)> = vec![
            (self.journal.as_fd(), 0),
            (theirs.as_fd(), 1),
            (standard_error.as_fd(), 2),
        ];
        descriptors.extend(
            self.folders
                .iter()
                .map(OwnedFd::as_fd)
                .zip(INHERITED_START..),
        );
        let mut environment = launch::environment();
        environment.push(OsString::from(format!("{COUNTED}={}", self.folders.len())));
        let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
        let binary = this_binary();
        start(&Program {
            path: &binary,
            arguments: &all,
            descriptors: &descriptors,
            environment: &environment,
        })
    }
}

/// A place of a breaker's own: a journal, a destination, and a source
/// folder holding the probe's file.
fn breakers_place() -> (TempDir, Handed) {
    let place = directory();
    fs::create_dir_all(place.path().join("to")).expect("made");
    fs::create_dir_all(place.path().join("src")).expect("made");
    fs::write(place.path().join("src").join(BENEATH), b"beneath").expect("written");
    fs::write(place.path().join("to").join(STAGED), b"staged").expect("written");
    // Opened as the service opens a journal for its helper.
    let journal = File::from(
        atomos_syscall::fs::open(
            place.path().join("journal"),
            OFlags::RDWR | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        )
        .expect("made"),
    );
    let handed = Handed {
        journal,
        folders: vec![
            opened(&place.path().join("to")),
            opened(&place.path().join("src")),
        ],
    };
    (place, handed)
}

/// The next message on `channel`, waited for within the strictest
/// timeout: `None` where the channel ended first, or failed.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn message_on(channel: &Channel, helper: &mut Helper) -> Option<Vec<u8>> {
    let mut buffer = vec![0; Reports::LONGEST];
    let mut ready = [PollFd::new(channel, PollFlags::IN)];
    if !matches!(
        poll(
            &mut ready,
            Some(&Timespec::from(Timeout::Answer.duration()))
        ),
        Ok(1)
    ) {
        let ended = helper.end();
        panic!(
            "the probe said nothing within {:?}: {ended:?}",
            Timeout::Answer.duration()
        )
    }
    let length = recvmsg(channel, &mut buffer, RecvFlags::DONTWAIT)
        .ok()?
        .length;
    // An empty message is the channel's end.
    buffer.truncate(length);
    (length > 0).then_some(buffer)
}

/// What the probe said on `channel`, within the strictest timeout:
/// `None` where it ended without a word.
fn said_on(channel: &Channel, helper: &mut Helper) -> Option<String> {
    message_on(channel, helper).map(|said| String::from_utf8_lossy(&said).into_owned())
}

/// The probe run with `arguments` to its end on a breaker's place: what
/// it said, and how it ended -- ended by the test once it said it, unless
/// it ended first.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
)]
fn run(arguments: &[&str]) -> (Option<String>, ChildStatus) {
    let (_place, handed) = breakers_place();
    let (channel, theirs) = framed::pair().expect("a channel");
    let mut helper = handed
        .start(arguments, &theirs, Helper::start)
        .unwrap_or_else(|error| panic!("the probe: {}", atomos_error::said(&error)));
    drop(theirs);
    let said = said_on(&channel, &mut helper);
    let ended = match helper.wait_within(Duration::ZERO) {
        Ok(Some(status)) => status,
        _ => helper.end().expect("ended"),
    };
    (said, ended)
}

/// One reference run: what the work is, how it is asked, what is said to
/// it while it runs, and how it must end.
struct Reference {
    what: &'static str,
    work: Work,
    resumed: Option<bool>,
    streams: usize,
    control: Option<Order>,
    end: End,
}

/// The helper run under the tracer on `reference`, its journal `journal`
/// at `journals`: the calls it made once confined.
fn traced_work(
    journals: &Journals,
    id: &str,
    reference: &Reference,
) -> Result<Vec<SystemCall>, Failed> {
    let atomos_operations::work::Kind::Copy(copy) = &reference.work.kind;
    let mut folders = vec![opened(&copy.destination)];
    folders.extend(copy.folders().into_iter().map(opened));
    let handed = Handed {
        journal: journals.opened(id).expect("its journal"),
        folders,
    };
    let (channel, theirs) = framed::pair().expect("a channel");
    let mut traced = handed
        .start(&["traced", "work"], &theirs, trace::traced)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let request = Request {
        operation: Operation::Copy,
        resumed: reference.resumed,
        settings: Settings {
            streams: std::num::NonZeroUsize::new(reference.streams).expect("streams"),
            barrier: Some(Duration::from_millis(1)),
        },
        boot: BOOT,
    };
    channel
        .send(&Order::Run(request).bytes(), &[])
        .expect("the request");
    if let Some(order) = reference.control {
        channel.send(&order.bytes(), &[]).expect("told");
    }
    let ran = ran_on(&channel, traced.helper());
    let _ = traced.helper().end();
    let trace = traced
        .finish(Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    let agrees = match (&ran, &reference.end) {
        // A failure's words are the copy's tests'; here, that it failed.
        (Some(Ran::Ended(End::Ended(Outcome::Failed(_)))), End::Ended(Outcome::Failed(_))) => true,
        (Some(Ran::Ended(end)), expected) => end == expected,
        _ => false,
    };
    if !agrees {
        return Err(format!("{}: ended {ran:?}, not {:?}", reference.what, reference.end).into());
    }
    let after = trace
        .after_confinement()
        .map_err(|error| atomos_error::said(&error))?;
    if after.is_empty() || trace.numbers().len() <= after.len() {
        return Err(format!("no confinement in the trace: {:?}", trace.numbers()).into());
    }
    Ok(after)
}

/// How the run on `channel` ended, as `helper` says it: none where it
/// closed the channel first, or said what is no report.
fn ran_on(channel: &Channel, helper: &mut Helper) -> Option<Ran> {
    loop {
        match Report::read(&message_on(channel, helper)?).ok()? {
            Report::Ran(ran) => return Some(ran),
            Report::Progress(_) => {}
        }
    }
}

/// The reference work at `place`: a tree copied whole by several
/// streams, a file from another file system by one, a name replaced, a
/// name refused, a copy cancelled, one stopped and then resumed, and an
/// ended one run again.
fn reference(place: &Path, shared: &Path) -> Vec<Reference> {
    let album = place.join("src/album");
    fs::create_dir_all(album.join("inner")).expect("folders");
    fs::write(album.join("one"), vec![1; 3 << 20]).expect("written");
    fs::write(album.join("empty"), b"").expect("written");
    fs::write(album.join("inner/two"), b"two").expect("written");
    std::os::unix::fs::symlink("one", album.join("link")).expect("a link");
    let other = shared.join("other");
    fs::write(&other, vec![3; 3 << 20]).expect("written");
    let copy = |sources: &[PathBuf], to: &str, conflict| {
        let destination = place.join(to);
        fs::create_dir_all(&destination).expect("made");
        common::works::copy(sources, destination, conflict)
    };
    let reference = |what, work, resumed, streams, control, end| Reference {
        what,
        work,
        resumed,
        streams,
        control,
        end,
    };
    let finished = || End::Ended(Outcome::Finished);
    vec![
        reference(
            "a tree",
            copy(std::slice::from_ref(&album), "a", Conflict::Refuse),
            None,
            4,
            None,
            finished(),
        ),
        reference(
            "a file of another file system",
            copy(&[other], "b", Conflict::Refuse),
            None,
            1,
            None,
            finished(),
        ),
        reference(
            "a name replaced",
            copy(std::slice::from_ref(&album), "a", Conflict::Replace),
            None,
            4,
            None,
            finished(),
        ),
        reference(
            "a name refused",
            copy(std::slice::from_ref(&album), "a", Conflict::Refuse),
            None,
            4,
            None,
            End::Ended(Outcome::Failed(String::new())),
        ),
        reference(
            "a copy cancelled",
            copy(std::slice::from_ref(&album), "c", Conflict::Refuse),
            None,
            4,
            Some(Order::Cancel),
            End::Ended(Outcome::Cancelled),
        ),
        reference(
            "a copy stopped",
            copy(std::slice::from_ref(&album), "d", Conflict::Refuse),
            None,
            4,
            Some(Order::Stop),
            End::Interrupted,
        ),
        reference(
            "a copy told to run again, which runs once",
            copy(std::slice::from_ref(&album), "x", Conflict::Refuse),
            None,
            4,
            Some(Order::Run(Request {
                operation: Operation::Copy,
                resumed: None,
                settings: Settings {
                    streams: std::num::NonZeroUsize::MIN,
                    barrier: None,
                },
                boot: BOOT,
            })),
            finished(),
        ),
    ]
}

/// Verifies: REQ-OPS-5. Technique: scenario (the reference work traced).
/// Oracle: the trace (the list holds exactly the calls the work makes).
fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let place = directory();
    let shared = tempfile::Builder::new()
        .tempdir_in("/dev/shm")
        .expect("a folder on another file system");
    let journals = Journals::new(place.path().join("journals"));
    let mut made = BTreeSet::new();
    for (index, reference) in reference(place.path(), shared.path()).iter().enumerate() {
        let id = format!("{:016x}", index + 1);
        let begun = Record::Begun {
            boot: BOOT,
            token: u64::try_from(index + 1).expect("small"),
            owner: Owner::Person,
            work: reference.work.clone(),
        };
        journals
            .begin(&id, &begun.framed().expect("a record"))
            .expect("begun");
        made.extend(traced_work(&journals, &id, reference)?);
        if reference.end == End::Interrupted {
            // Gone on with to its end, and then run again once ended.
            for (resumed, end) in [
                (Some(false), End::Ended(Outcome::Finished)),
                (None, End::Ended(Outcome::Finished)),
            ] {
                let again = Reference {
                    what: "a copy gone on with",
                    work: reference.work.clone(),
                    resumed,
                    streams: 4,
                    control: None,
                    end,
                };
                made.extend(traced_work(&journals, &id, &again)?);
            }
        }
    }
    let made: Vec<SystemCall> = made.into_iter().collect();
    let list =
        AllowList::read(running::SYSTEM_CALLS).map_err(|error| atomos_error::said(&error))?;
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

/// Verifies: REQ-OPS-16. Technique: scenario (the confined helper panics,
/// its message naming a person's file). Oracle: specification
/// (coretech-r67, the coordinator's ruling of 2026-12-29: the crash
/// handler is the one crash taker, and a helper has no panic hook of its
/// own) -- the panic ends the helper by itself, as it ends any program,
/// and nothing of it comes on the channel: no message, and the message's
/// words nowhere.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
)]
fn a_panic_ends_the_helper_and_sends_nothing_on_its_channel() -> Result<(), Failed> {
    let (_place, handed) = breakers_place();
    let (channel, theirs) = framed::pair().expect("a channel");
    let mut helper = handed
        .start(&["helper", "panic"], &theirs, Helper::start)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    // Every message until the channel ends, as the panic ends the probe.
    let mut came = Vec::new();
    while let Some(message) = message_on(&channel, &mut helper) {
        came.extend_from_slice(&message);
    }
    let ended = helper
        .wait_within(Timeout::Answer.duration())
        .map_err(|error| atomos_error::said(&error))?;
    let _ = helper.end();
    if came
        .windows(SECRET.len())
        .any(|window| window == SECRET.as_bytes())
    {
        return Err(format!("the panic's message came: {came:02x?}").into());
    }
    if came.is_empty() && ended.is_some() {
        Ok(())
    } else {
        Err(format!("ended {ended:?}, and came {came:02x?}").into())
    }
}

/// Verifies: REQ-OPS-5. Technique: breaker with its control. Oracle:
/// specification (Landlock grants beneath the folders handed alone,
/// cutting a file to a run that goes on from the middle of one alone, and
/// each helper what its operation does of what the app proved: no folder
/// made for an app that proved files alone, and a helper that removes
/// what an ended work staged making nothing and reading no source).
fn landlock_grants_the_helper_its_folders_alone_and_without_it_more_opens() -> Result<(), Failed> {
    for (layers, action, expected) in [
        ("privileges,access", "open", "refused 13"),
        ("privileges,access", "write", "refused 13"),
        ("privileges,access", "beneath", "ok"),
        // A run cuts a file only where it goes on from the middle of one:
        // any other makes and writes, and cuts nothing.
        ("privileges,access", "cut", "ok"),
        ("privileges,uncut", "cut", "refused 13"),
        ("privileges,uncut", "make", "ok"),
        ("privileges,access", "folder", "ok"),
        ("privileges,files", "folder", "refused 13"),
        ("privileges,files", "make", "ok"),
        ("helper-files", "folder", "refused 13"),
        ("helper", "folder", "ok"),
        ("privileges,cleaning", "remove", "ok"),
        ("privileges,cleaning", "make", "refused 13"),
        ("privileges,cleaning", "folder", "refused 13"),
        ("privileges,cleaning", "beneath", "refused 13"),
        ("limits,privileges", "open", "ok"),
        ("limits,privileges", "write", "ok"),
    ] {
        let (said, _) = run(&[layers, action]);
        if said.as_deref() != Some(expected) {
            return Err(format!("{action} under {layers}: {said:?}, not {expected}").into());
        }
    }
    Ok(())
}

/// Verifies: REQ-OPS-5. Technique: breaker with its control. Oracle:
/// specification (a call off the list ends the helper).
fn the_filter_ends_the_helper_at_a_call_off_its_list_and_without_it_the_call_runs()
-> Result<(), Failed> {
    for layers in ["privileges,calls", "helper"] {
        let (said, ended) = run(&[layers, "socket"]);
        if said.is_some() || ended != ChildStatus::Killed(Signal::SYS) {
            return Err(format!("a socket made under {layers}: {said:?}, {ended:?}").into());
        }
        // The control of the end: under the same layers the probe reaches
        // its action and speaks, so that the end above is the call's.
        let (said, ended) = run(&[layers, "ready"]);
        if said.as_deref() != Some("ok") || ended != ChildStatus::Killed(Signal::KILL) {
            return Err(format!("the probe ready under {layers}: {said:?}, {ended:?}").into());
        }
    }
    // The control: without the filter the call is made.
    let (said, _) = run(&["limits,privileges,access", "socket"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("a socket made without the filter: {said:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-OPS-5. Technique: breaker with its control. Oracle:
/// specification (the address space is bounded).
fn the_helper_maps_no_more_than_its_limit_and_without_it_more() -> Result<(), Failed> {
    let (said, _) = run(&["limits", "map"]);
    if said.as_deref() != Some("refused") {
        return Err(format!("2 GiB mapped under the limits: {said:?}").into());
    }
    let (said, _) = run(&["privileges", "map"]);
    if said.as_deref() != Some("ok") {
        return Err(format!("2 GiB mapped without the limits: {said:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-OPS-5. Technique: error guessing. Oracle: specification
/// (no work without a destination, and an end without a request): the
/// helper's own work where it is handed too little, a channel closed
/// before a request and a request with no folder to run it on.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
)]
fn a_helper_handed_no_request_or_no_folders_ends_its_work_at_once() -> Result<(), Failed> {
    let (_place, handed) = breakers_place();
    let (channel, theirs) = framed::pair().expect("a channel");
    let mut helper = handed
        .start(&["privileges", "work"], &theirs, Helper::start)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    drop(channel);
    match helper.wait_within(Timeout::Answer.duration()) {
        Ok(Some(ChildStatus::Exited(0))) => {}
        ended => return Err(format!("handed no request: {ended:?}").into()),
    }
    let none = Handed {
        journal: handed.journal,
        folders: Vec::new(),
    };
    let (channel, theirs) = framed::pair().expect("a channel");
    let mut helper = none
        .start(&["privileges", "work"], &theirs, Helper::start)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let request = Request {
        operation: Operation::Copy,
        resumed: None,
        settings: Settings {
            streams: std::num::NonZeroUsize::MIN,
            barrier: None,
        },
        boot: BOOT,
    };
    channel
        .send(&Order::Run(request).bytes(), &[])
        .expect("the request");
    let ran = ran_on(&channel, &mut helper);
    let _ = helper.end();
    if ran != Some(Ran::Broken("it was handed no destination".to_owned())) {
        return Err(format!("handed no folders: {ran:?}").into());
    }
    Ok(())
}

/// Verifies: REQ-OPS-5, REQ-OPS-9. Technique: scenario (the helper's own
/// confinement, granted what a copy does beneath the destination, which
/// holds no `REFER`). Oracle: observation (the kernel's word on the copy)
/// -- a tree of folders in folders is copied whole, and a file copied over
/// a file of its name replaces it, each staged and published within the
/// destination, so that a copy needs no right to move between folders
/// (decision 0335 §4, amended 2026-12-24).
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts its probe, this binary as the helper, by the launcher itself with descriptors of its choosing, to break what the one start of a helper never does (decision 0350)"
)]
fn folders_in_folders_and_a_file_over_its_name_are_copied_by_the_helper_without_refer()
-> Result<(), Failed> {
    if DESTINATION.contains(AccessFs::REFER) {
        return Err(format!("a copy's destination is granted REFER: {DESTINATION:?}").into());
    }
    let place = directory();
    let album = place.path().join("src/album");
    fs::create_dir_all(album.join("inner/deeper/deepest")).expect("folders");
    fs::write(album.join("top"), b"top").expect("written");
    fs::write(album.join("inner/deeper/deepest/file"), b"deep").expect("written");
    let cover = place.path().join("src/cover.png");
    fs::write(&cover, b"new cover").expect("written");
    let destination = place.path().join("to");
    fs::create_dir_all(&destination).expect("made");
    fs::write(destination.join("cover.png"), b"old").expect("written");
    let work = common::works::copy(&[album, cover], destination.clone(), Conflict::Replace);
    let journals = Journals::new(place.path().join("journals"));
    let id = "0000000000000001";
    let begun = Record::Begun {
        boot: BOOT,
        token: 1,
        owner: Owner::Person,
        work: work.clone(),
    };
    journals
        .begin(id, &begun.framed().expect("a record"))
        .expect("begun");
    let atomos_operations::work::Kind::Copy(copy) = &work.kind;
    let mut folders = vec![opened(&copy.destination)];
    folders.extend(copy.folders().into_iter().map(opened));
    let handed = Handed {
        journal: journals.opened(id).expect("its journal"),
        folders,
    };
    let (channel, theirs) = framed::pair().expect("a channel");
    let mut helper = handed
        .start(&["helper", "work"], &theirs, Helper::start)
        .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let request = Request {
        operation: Operation::Copy,
        resumed: None,
        settings: Settings {
            streams: std::num::NonZeroUsize::MIN,
            barrier: None,
        },
        boot: BOOT,
    };
    channel
        .send(&Order::Run(request).bytes(), &[])
        .expect("the request");
    let ran = ran_on(&channel, &mut helper);
    let _ = helper.end();
    if ran != Some(Ran::Ended(End::Ended(Outcome::Finished))) {
        return Err(format!("the copy under the helper's grants: {ran:?}").into());
    }
    let read = |path: &str| fs::read(destination.join(path)).ok();
    for (path, expected) in [
        ("album/top", &b"top"[..]),
        ("album/inner/deeper/deepest/file", b"deep"),
        ("cover.png", b"new cover"),
    ] {
        if read(path).as_deref() != Some(expected) {
            return Err(format!("{path}: {:?}", read(path)).into());
        }
    }
    let mut names: Vec<OsString> = fs::read_dir(&destination)
        .expect("listed")
        .map(|item| item.expect("an item").file_name())
        .collect();
    names.sort();
    if names != [OsString::from("album"), OsString::from("cover.png")] {
        return Err(format!("left in the destination: {names:?}").into());
    }
    Ok(())
}
