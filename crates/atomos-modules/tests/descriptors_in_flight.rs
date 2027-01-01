// SPDX-License-Identifier: Apache-2.0

//! What the person's units' limits of open files leave the session's
//! programs, held to the kernel the tests run on (rulebook R22.64,
//! measurement 0497).
//!
//! The kernel counts the descriptors a user's processes have sent over Unix
//! sockets and nobody has received, one count for all of them, and refuses
//! a sender whose own soft limit of open files the count has passed
//! (`ETOOMANYREFS`, unix(7)). Every program of a person's session runs as
//! the person, the apps among them. The units the desktop writes give an
//! app [`APP_FILES`] at the most and every program of the session that must
//! go on [`SESSION_FILES`]; the trials hold that an app hoarding all it
//! can -- its soft limit raised to its hard one, its descriptors sent a
//! full message at a time into sockets nobody reads -- leaves a sender at
//! [`SESSION_FILES`] passing, and, as the breaker, that the same hoarder
//! without the app's limit stops it.
//!
//! **Where.** The count is the kernel user's, so a trial that hoarded as
//! the person would stop every other test of theirs that passes a
//! descriptor: each runs as a kernel user of its own
//! (`atomos_testkit::kernel_user`), its hoarders and senders -- this
//! binary, in a role -- with it, and finds that user holding nothing in
//! flight first. A role answers its trial through a named pipe the trial
//! made for it (`atomos_testkit::told`), opened before it sends anything,
//! so that no limit it reaches keeps its answer from being written.

use std::ffi::OsString;
use std::fs::File;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::Path;
use std::process::ExitCode;

use atomos_modules::systemd::person::{
    APP_FILES, APP_FILES_AT_START, APPS_IN_FLIGHT, SESSION_FILES,
};
use atomos_syscall::net::{self, AddressFamily, MAX_DESCRIPTORS, SendFlags, SocketType, Waiting};
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::kernel_user;
use atomos_testkit::run::{Kept, Run};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::told;

/// The first argument that makes this binary a hoarder, then its limits
/// as a unit gives them, `<soft>:<hard>`, or `inherited`, and the pipe it
/// answers through; it raises its soft limit to its hard one, sends
/// descriptors until the kernel refuses, says `held <count> refused
/// <errno>`, and holds them until it is killed.
const HOARD: &str = "hoard";

/// The first argument that makes this binary a sender, then its soft
/// limit and the pipe it answers through; it sends one descriptor and says
/// `passed`, or `refused <errno>`.
const SEND: &str = "send";

/// The named pipe at `path` a role answers its trial through
/// ([`told::pipe`]), opened for writing: it waits for the trial's reading.
fn answering(path: &str) -> Option<File> {
    std::fs::OpenOptions::new().write(true).open(path).ok()
}

/// `line`, the role's answer, written to `pipe` and the pipe closed, where
/// the trial reads it ([`told::told`]); an answer that cannot be written is
/// one the trial misses, and says so.
fn say(pipe: Option<File>, line: &str) {
    use std::io::Write as _;
    if let Some(mut pipe) = pipe {
        let _ = writeln!(pipe, "{line}");
    }
}

/// A trial's body.
type Body = fn() -> Result<(), Failed>;

/// The trials, by name.
const TRIALS: [(&str, Body); 3] = [
    (
        "an_app_hoarding_all_it_can_leaves_the_session_s_programs_passing_descriptors",
        an_app_hoarding_all_it_can_leaves_the_session_s_programs_passing_descriptors,
    ),
    (
        "without_the_app_s_limit_a_hoarder_stops_the_session_s_programs",
        without_the_app_s_limit_a_hoarder_stops_the_session_s_programs,
    ),
    (
        "a_user_namespace_that_maps_the_same_id_shares_the_count",
        a_user_namespace_that_maps_the_same_id_shares_the_count,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some(HOARD) => hoard(
            arguments.get(2).map_or("", String::as_str),
            answering(arguments.get(3).map_or("", String::as_str)),
        ),
        Some(SEND) => send(
            arguments.get(2).map_or("", String::as_str),
            answering(arguments.get(3).map_or("", String::as_str)),
        ),
        _ => {
            let trials = TRIALS
                .into_iter()
                .map(|(name, trial)| Trial::test(name, move || as_its_own_user(name, trial)))
                .collect();
            // One at a time: the trials share their kernel user's count.
            atomos_test_harness::main(Threads::Main, |_| trials)
        }
    }
}

// ---------------------------------------------------------------------------
// The roles: this binary as a hoarder and as a sender.
// ---------------------------------------------------------------------------

/// The hoarder: its limits laid as `limits` says, its soft limit raised to
/// its hard one, and descriptors sent a full message at a time into socket
/// pairs nobody reads -- another pair where one is full -- until the
/// kernel refuses; what it holds said through `pipe`, and held until it is
/// killed.
fn hoard(limits: &str, mut pipe: Option<File>) -> ! {
    let mut fail = |what: &str| -> ! {
        say(pipe.take(), &format!("failed {what}"));
        std::process::exit(2)
    };
    let given = match limits.split_once(':') {
        Some((soft, hard)) => match (soft.parse(), hard.parse()) {
            (Ok(soft), Ok(hard)) => Some(Rlimit {
                current: Some(soft),
                maximum: Some(hard),
            }),
            _ => fail("limits that are no numbers"),
        },
        None if limits == "inherited" => None,
        None => fail("limits that are no numbers"),
    };
    if let Some(given) = given
        && setrlimit(Resource::Nofile, given).is_err()
    {
        fail("the unit's limits");
    }
    let Ok(now) = getrlimit(Resource::Nofile) else {
        fail("the limits read")
    };
    let raised = Rlimit {
        current: now.maximum,
        maximum: now.maximum,
    };
    if setrlimit(Resource::Nofile, raised).is_err() {
        fail("the soft limit raised");
    }
    let Ok(null) = File::open("/dev/null") else {
        fail("/dev/null opened")
    };
    let message = vec![null.as_fd(); MAX_DESCRIPTORS];
    let (_kept, held, refused) = hoarded(&message);
    say(
        pipe,
        &format!("held {held} refused {}", refused.raw_os_error()),
    );
    // Held until killed: nothing wakes a parked thread but its own unpark.
    loop {
        std::thread::park();
    }
}

/// `message` sent into socket pairs nobody reads, another pair where one
/// is full, until the kernel refuses: the pairs, kept by the caller while
/// it holds, how many descriptors are in flight, and the refusal.
fn hoarded(message: &[BorrowedFd<'_>]) -> (Vec<(OwnedFd, OwnedFd)>, usize, Errno) {
    let mut pairs = Vec::new();
    let mut held = 0;
    loop {
        let pair = match net::socketpair_waiting(
            AddressFamily::UNIX,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        ) {
            Ok(pair) => pair,
            Err(errno) => return (pairs, held, errno),
        };
        loop {
            match net::sendmsg(&pair.0, b"x", message, SendFlags::NOSIGNAL) {
                Ok(_) => held += MAX_DESCRIPTORS,
                // This pair is full: another.
                Err(Errno::AGAIN) => break,
                Err(errno) => {
                    pairs.push(pair);
                    return (pairs, held, errno);
                }
            }
        }
        pairs.push(pair);
    }
}

/// The sender: its soft limit lowered or raised to `soft`, one descriptor
/// sent into a pair of its own, and whether the kernel let it through said
/// through `pipe`.
fn send(soft: &str, pipe: Option<File>) -> ExitCode {
    let Ok(soft) = soft.parse::<u64>() else {
        say(pipe, "failed a soft limit that is no number");
        return ExitCode::from(2);
    };
    let (Ok(pair), Ok(null)) = (
        net::socketpair(AddressFamily::UNIX, SocketType::STREAM, None),
        File::open("/dev/null"),
    ) else {
        say(pipe, "failed a pair made");
        return ExitCode::from(2);
    };
    let Ok(before) = getrlimit(Resource::Nofile) else {
        say(pipe, "failed the limit of open files read");
        return ExitCode::from(2);
    };
    let limit = Rlimit {
        current: Some(soft),
        maximum: before.maximum,
    };
    if setrlimit(Resource::Nofile, limit).is_err() {
        say(pipe, &format!("failed the soft limit set to {soft}"));
        return ExitCode::from(2);
    }
    let sent = net::sendmsg(&pair.0, b"x", &[null.as_fd()], SendFlags::NOSIGNAL);
    // The limit it had back, for what the process opens at its end: the
    // record of a build measured for coverage among it.
    if setrlimit(Resource::Nofile, before).is_err() {
        say(pipe, "failed the soft limit set back");
        return ExitCode::from(2);
    }
    match sent {
        Ok(_) => say(pipe, "passed"),
        Err(errno) => say(pipe, &format!("refused {}", errno.raw_os_error())),
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// The trials, in a user namespace of their own.
// ---------------------------------------------------------------------------

/// Runs `inside` as a kernel user of the trial's own
/// (`atomos_testkit::kernel_user`): the trial `name` runs this binary again
/// as that user, and passes where it passed there.
fn as_its_own_user(name: &str, inside: Body) -> Result<(), Failed> {
    if kernel_user::entered(name).map_err(|error| Failed::from(atomos_error::said(&error)))? {
        inside()
    } else {
        Ok(())
    }
}

/// This binary's path, as a word.
fn this() -> Result<OsString, Failed> {
    std::env::current_exe()
        .map(std::path::PathBuf::into_os_string)
        .map_err(|error| {
            Failed::from(format!(
                "the test's own binary: {}",
                atomos_error::said(&error)
            ))
        })
}

/// A named pipe for one role's answer ([`told::pipe`]), in a directory of
/// its own, kept with it: in the temporary directory of the trial's kernel
/// user, its namespace's `/tmp`, which `TMPDIR` names there
/// (`atomos_testkit::kernel_user`). Neither the test's target directory nor
/// the job's directory in shared memory (`atomos_testkit::shallow`), the
/// person's, mode 0711, is its to write in.
fn answer_pipe() -> Result<(tempfile::TempDir, std::path::PathBuf), Failed> {
    let directory = tempfile::Builder::new()
        .prefix("atomos-in-flight-answer-")
        .tempdir()
        .map_err(|error| {
            Failed::from(format!(
                "a directory for a role's answer: {}",
                atomos_error::said(&error)
            ))
        })?;
    let path = directory.path().join("answer");
    told::pipe(&path);
    Ok((directory, path))
}

/// What the role answered through `path` within its time, `what` naming
/// it where it did not.
fn role_s_answer(what: &str, path: &Path) -> String {
    told::told(what, path, Timeout::Start)
}

/// A hoarder kept while the trial looks.
struct Hoarder {
    kept: Kept,
    /// How many descriptors it holds in flight.
    held: usize,
    /// What the kernel answered the send that it stopped at.
    refused: i32,
}

impl Hoarder {
    /// Killed, and what it held let go with its sockets.
    fn let_go(mut self) {
        self.kept.stop();
    }

    /// Started with `limits`, behind `before` -- a namespace of its own,
    /// for one -- and what it holds read.
    fn started(before: &[&str], limits: &str) -> Result<Self, Failed> {
        let (_directory, pipe) = answer_pipe()?;
        let role = [
            this()?,
            OsString::from(HOARD),
            OsString::from(limits),
            pipe.clone().into_os_string(),
        ];
        // Behind `before`'s program where it names one, else this binary.
        let mut words: Vec<OsString> = before.iter().map(OsString::from).chain(role).collect();
        let program = words.remove(0);
        let arguments = words;
        let kept = Kept::started(program, arguments)
            .map_err(|error| Failed::from(format!("a hoarder: {}", atomos_error::said(&error))))?;
        let first = role_s_answer(&format!("a hoarder at {limits}'s answer"), &pipe);
        let parsed = first
            .strip_prefix("held ")
            .and_then(|rest| rest.trim().split_once(" refused "))
            .and_then(|(held, refused)| Some((held.parse().ok()?, refused.parse().ok()?)));
        let Some((held, refused)) = parsed else {
            return Err(Failed::from(format!(
                "a hoarder at {limits} said: {first:?}"
            )));
        };
        Ok(Self {
            kept,
            held,
            refused,
        })
    }
}

/// What a sender of one descriptor at the soft limit `soft` was answered:
/// `None` where it passed, else the kernel's error.
fn sender_s_answer(soft: u64) -> Result<Option<i32>, Failed> {
    let (_directory, pipe) = answer_pipe()?;
    let sender = Run::new(this()?)
        .args([
            OsString::from(SEND),
            OsString::from(soft.to_string()),
            pipe.clone().into_os_string(),
        ])
        .timeout(Timeout::Start);
    // The sender's open of its pipe waits for the reading: it runs beside.
    let (said, ran) = std::thread::scope(|scope| {
        let running = scope.spawn(|| sender.output());
        let said = role_s_answer(&format!("a sender at {soft}'s answer"), &pipe);
        (said, running.join())
    });
    ran.map_err(|_| Failed::from(format!("a sender at {soft}: its run unwound")))?
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    match said.trim() {
        "passed" => Ok(None),
        other => other
            .strip_prefix("refused ")
            .and_then(|errno| errno.parse().ok())
            .map(Some)
            .ok_or_else(|| Failed::from(format!("a sender at {soft}: {said:?}"))),
    }
}

/// `ETOOMANYREFS`, as the kernel numbers it: the answer to a sender the
/// count refuses.
const TOO_MANY: Option<i32> = Some(Errno::TOOMANYREFS.raw_os_error());

/// The trial's kernel user holds nothing in flight: a sender at a soft
/// limit of none passes only where the count is none.
fn idle() -> Result<(), Failed> {
    match sender_s_answer(0)? {
        None => Ok(()),
        Some(errno) => Err(Failed::from(format!(
            "the trial's kernel user already holds descriptors in flight (a sender at a soft \
             limit of none was answered errno {errno}): another run of this test beside it?"
        ))),
    }
}

/// `expected` of `what`, or a failure that says both.
fn held_to<T: PartialEq + std::fmt::Debug + Copy>(
    what: &str,
    seen: T,
    expected: T,
) -> Result<(), Failed> {
    if seen == expected {
        Ok(())
    } else {
        Err(Failed::from(format!("{what}: {seen:?}, not {expected:?}")))
    }
}

/// Verifies: REQ-BOOT-231, R22.64. Technique: boundary. Oracle: unix(7),
/// `ETOOMANYREFS`; measurement 0497. Escape: ESC-68.
///
/// An app at the limits its unit gives it ([`APP_FILES_AT_START`] to
/// [`APP_FILES`]), hoarding all it can, holds at most [`APPS_IN_FLIGHT`];
/// a second app adds nothing; and a program of the session at
/// [`SESSION_FILES`] still passes a descriptor. As its control, a sender at
/// an app's soft limit at its start, which the hoard does stop: the count
/// is real, and an app is no program that must go on.
fn an_app_hoarding_all_it_can_leaves_the_session_s_programs_passing_descriptors()
-> Result<(), Failed> {
    idle()?;
    // The session's sender raises its soft limit to it.
    hard_at_least(u64::from(SESSION_FILES))?;
    let app = format!("{APP_FILES_AT_START}:{APP_FILES}");
    let first = Hoarder::started(&[], &app)?;
    held_to("the first app's refusal", Some(first.refused), TOO_MANY)?;
    let held = u32::try_from(first.held).map_err(|_| Failed::from("a hoard past u32"))?;
    if held <= APP_FILES || held > APPS_IN_FLIGHT {
        return Err(Failed::from(format!(
            "an app at {app} held {held} in flight, not above {APP_FILES} and at most \
             {APPS_IN_FLIGHT}"
        )));
    }
    let second = Hoarder::started(&[], &app)?;
    held_to(
        "what a second app adds",
        (second.held, second.refused),
        (0, Errno::TOOMANYREFS.raw_os_error()),
    )?;
    held_to(
        "a program of the session's beside the apps' hoard",
        sender_s_answer(u64::from(SESSION_FILES))?,
        None,
    )?;
    held_to(
        "an app at its start beside the hoard",
        sender_s_answer(u64::from(APP_FILES_AT_START))?,
        TOO_MANY,
    )?;
    first.let_go();
    second.let_go();
    held_to(
        "a program of the session's once the apps let go",
        sender_s_answer(0)?,
        None,
    )
}

/// The trial's hard limit of open files, which its hoarders and senders
/// inherit, at least `needed`: said where it is not.
fn hard_at_least(needed: u64) -> Result<(), Failed> {
    let inherited = getrlimit(Resource::Nofile)
        .map_err(|errno| {
            Failed::from(format!(
                "the limit of open files: {}",
                atomos_error::said(&errno)
            ))
        })?
        .maximum;
    if inherited.is_some_and(|hard| hard < needed) {
        return Err(Failed::from(format!(
            "the hard limit of open files is {inherited:?}, below the {needed} the trial needs: \
             raise it (ulimit -Hn)"
        )));
    }
    Ok(())
}

/// Verifies: REQ-BOOT-231, R22.64. Technique: fault-injection. Oracle:
/// unix(7), `ETOOMANYREFS`; measurement 0497. Escape: ESC-68.
///
/// The breaker: the hoarder without the app's limit, at the hard limit the
/// trial inherited (systemd's 524,288 on a machine), holds past
/// [`SESSION_FILES`] and stops a program of the session at it.
fn without_the_app_s_limit_a_hoarder_stops_the_session_s_programs() -> Result<(), Failed> {
    idle()?;
    hard_at_least(u64::from(SESSION_FILES) + 2 * MAX_DESCRIPTORS as u64)?;
    let hoarder = Hoarder::started(&[], "inherited")?;
    if hoarder.held <= SESSION_FILES as usize {
        return Err(Failed::from(format!(
            "a hoarder without the app's limit held {}, not past {SESSION_FILES}",
            hoarder.held
        )));
    }
    held_to(
        "a program of the session's beside a hoard without the app's limit",
        sender_s_answer(u64::from(SESSION_FILES))?,
        TOO_MANY,
    )
}

/// Verifies: R22.64. Technique: fault-injection. Oracle: the kernel's
/// per-user count (unix(7)); measurement 0497. Escape: ESC-68.
///
/// What an app's sandbox must know of the count (roadmap M22.3): a user
/// namespace that maps the app to the same kernel user shares the count --
/// a hoard in it stops a sender outside at the hoarder's soft limit -- and
/// lets go of it with the hoarder. No sandbox of atomos's gives an app a
/// user namespace yet: the namespace is `unshare --user
/// --map-current-user`'s, one ID mapped as systemd's `PrivateUsers=yes`
/// maps the sound server's daemons' (measurement 0497, "Which namespace
/// this is"); once M22.3 makes the apps' own, this trial is to run in it.
fn a_user_namespace_that_maps_the_same_id_shares_the_count() -> Result<(), Failed> {
    idle()?;
    let soft = APP_FILES_AT_START;
    let limits = format!("{soft}:{soft}");
    let nested = Hoarder::started(
        &["/usr/bin/unshare", "--user", "--map-current-user"],
        &limits,
    )?;
    held_to(
        "the nested hoarder's refusal",
        Some(nested.refused),
        TOO_MANY,
    )?;
    held_to(
        "a sender outside beside a hoard in a namespace of the same ID",
        sender_s_answer(u64::from(soft))?,
        TOO_MANY,
    )?;
    nested.let_go();
    held_to(
        "a sender once the nested hoarder let go",
        sender_s_answer(0)?,
        None,
    )?;
    Ok(())
}
