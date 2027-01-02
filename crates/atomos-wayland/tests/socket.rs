// SPDX-License-Identifier: Apache-2.0

//! The listening socket: bound by name or at the first free one, a client
//! handed over as it connects, and a refused `accept(2)` -- a process out of
//! descriptors, `EMFILE` -- waited out and said, the event loop never ended.
//!
//! Each test runs in a process of its own, this test binary started again
//! on that one test: the runtime directory is the process's working
//! directory and the descriptor limit the process's own, neither of which
//! one test may change under another running beside it.

mod common;

use std::cell::RefCell;
use std::convert::Infallible;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{
    EventLoop, EventSource, Poll, PostAction, Readiness, RegistrationToken, TimeoutAction, Timer,
    Token, TokenFactory,
};
use atomos_journal::Priority;
use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use atomos_serving::accepting::FIRST_PAUSE;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::socket::{Accepted, ListeningSocketSource, Unbound};

/// Set in the process a test starts for itself.
const ITS_OWN: &str = "ATOMOS_WAYLAND_SOCKET_TEST";

/// `EMFILE`, as Linux numbers it.
const EMFILE: i32 = 24;

/// The runtime directory a test binds in: its process's own working
/// directory, reached through `/proc`, never by its path -- a socket's
/// address holds 107 bytes, and a target directory deep in a checkout is
/// longer (§5d rule 40).
const RUNTIME: &str = "/proc/self/cwd";

/// Whether this is the process `test` runs in. Where it is not, the test
/// binary is started again on `test` alone, in a directory of its own that
/// is its runtime directory ([`RUNTIME`]), and must pass there.
fn in_its_own_process(test: &str) -> bool {
    if std::env::var_os(ITS_OWN).is_some() {
        return true;
    }
    let directory =
        tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a runtime directory");
    let mut command =
        atomos_testkit::run::command(std::env::current_exe().expect("this test binary"));
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(ITS_OWN, "1")
        .current_dir(directory.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command
        .spawn()
        .expect("the test started in a process of its own");
    // Its end waited for on its pidfd; killed where it did not end.
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("the test's process asked"),
        "{test} did not end in its own process"
    );
    let output = child.wait_with_output().expect("the test's output");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
    false
}

/// What the loop was handed, in order.
type Seen = Vec<Accepted>;

/// `event_loop` dispatched until `enough` holds of what it handed over; its
/// every dispatch must go on.
fn dispatched(event_loop: &mut EventLoop<Seen>, seen: &mut Seen, enough: impl Fn(&Seen) -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !enough(seen) {
        assert!(
            Instant::now() < deadline,
            "the loop handed over only {seen:?}"
        );
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), seen)
            .expect("the loop goes on");
    }
}

fn refusals(seen: &Seen) -> usize {
    seen.iter()
        .filter(|accepted| matches!(accepted, Accepted::Refused { .. }))
        .count()
}

/// The process ID the pidfd `process` names, as its fdinfo says.
fn pid_of(process: &impl AsRawFd) -> u32 {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", process.as_raw_fd()))
        .expect("the pidfd's fdinfo");
    info.lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse().ok())
        .expect("a Pid line")
}

fn clients(seen: &Seen) -> usize {
    seen.iter()
        .filter(|accepted| matches!(accepted, Accepted::Client { .. }))
        .count()
}

/// An event loop with `socket` in it, handing over to a list.
fn looping(socket: ListeningSocketSource) -> (EventLoop<Seen>, RegistrationToken) {
    let event_loop = EventLoop::<Seen>::new().expect("an event loop");
    let token = event_loop
        .handle()
        .insert_source(socket, |accepted, seen: &mut Seen| seen.push(accepted))
        .expect("the socket in the loop");
    (event_loop, token)
}

/// Every descriptor this process may open, taken: the limit lowered to a
/// few above the highest open, then each below it opened.
struct Exhausted {
    taken: Vec<File>,
}

impl Exhausted {
    fn new() -> Self {
        let highest = std::fs::read_dir("/proc/self/fd")
            .expect("the process's descriptors")
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
            .max()
            .expect("a descriptor open");
        let limit = getrlimit(Resource::Nofile).expect("the limit");
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(highest + 16),
                maximum: limit.maximum,
            },
        )
        .expect("the descriptor limit lowered");
        let mut taken = Vec::new();
        loop {
            match File::open("/dev/null") {
                Ok(file) => taken.push(file),
                Err(error) => {
                    assert_eq!(
                        error.raw_os_error(),
                        Some(EMFILE),
                        "{}",
                        atomos_error::said(&error)
                    );
                    break;
                }
            }
        }
        Self { taken }
    }

    /// A client connected to `name` with the one descriptor given back for
    /// it: the process is out of descriptors again.
    fn connect(&mut self, name: &str) -> UnixStream {
        drop(self.taken.pop());
        UnixStream::connect(name).expect("a client connected")
    }
}

#[test]
fn a_socket_is_bound_by_its_name_and_says_it() {
    if !in_its_own_process("a_socket_is_bound_by_its_name_and_says_it") {
        return;
    }
    let socket = ListeningSocketSource::bind(Path::new(RUNTIME), "atomos-0").expect("bound");
    assert_eq!(socket.name(), "atomos-0");
    assert!(Path::new("atomos-0").exists());
    // The name is locked against a second compositor, and said so.
    let taken = ListeningSocketSource::bind(Path::new(RUNTIME), "atomos-0").expect_err("taken");
    assert!(
        matches!(&taken, Unbound::Taken(name) if name == "atomos-0"),
        "{taken:?}"
    );
    assert_eq!(taken.to_string(), "atomos-0 is held by another compositor");
}

#[test]
fn the_first_free_name_is_bound() {
    if !in_its_own_process("the_first_free_name_is_bound") {
        return;
    }
    let first = ListeningSocketSource::bind_free(Path::new(RUNTIME)).expect("bound");
    let second = ListeningSocketSource::bind_free(Path::new(RUNTIME)).expect("bound");
    assert_eq!((first.name(), second.name()), ("wayland-1", "wayland-2"));
}

#[test]
fn once_every_free_name_is_taken_that_is_said() {
    if !in_its_own_process("once_every_free_name_is_taken_that_is_said") {
        return;
    }
    let held: Vec<ListeningSocketSource> = (1..=32)
        .map(|_| ListeningSocketSource::bind_free(Path::new(RUNTIME)).expect("bound"))
        .collect();
    assert_eq!(
        held.last().map(ListeningSocketSource::name),
        Some("wayland-32")
    );
    let refused = ListeningSocketSource::bind_free(Path::new(RUNTIME)).expect_err("all taken");
    assert_eq!(
        refused.to_string(),
        "every name of wayland-1 to wayland-32 is held by another compositor"
    );
}

#[test]
fn a_socket_whose_path_is_too_long_for_its_address_is_said() {
    if !in_its_own_process("a_socket_whose_path_is_too_long_for_its_address_is_said") {
        return;
    }
    // A directory whose path, with the name, is past the 107 bytes a
    // socket's address holds: its lock file is made, the socket is not.
    let deep = Path::new(RUNTIME).join("d".repeat(120));
    std::fs::create_dir(&deep).expect("a deep directory");
    let refused = ListeningSocketSource::bind(&deep, "atomos-0").expect_err("too long");
    let Unbound::Io { path, .. } = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(*path, deep.join("atomos-0"));
    assert_eq!(
        refused.to_string(),
        format!("{} could not be bound", deep.join("atomos-0").display())
    );
}

#[test]
fn no_socket_is_bound_in_a_directory_that_is_not_there() {
    if !in_its_own_process("no_socket_is_bound_in_a_directory_that_is_not_there") {
        return;
    }
    // Its lock file cannot be made there: said by the directory.
    let missing = Path::new(RUNTIME).join("missing");
    for refused in [
        ListeningSocketSource::bind(&missing, "atomos-0").expect_err("refused"),
        ListeningSocketSource::bind_free(&missing).expect_err("refused"),
    ] {
        assert!(
            matches!(&refused, Unbound::Unwritable(directory) if *directory == missing),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "the lock file of a socket could not be made in /proc/self/cwd/missing"
        );
    }
}

#[test]
fn a_client_is_handed_over_as_it_connects() {
    if !in_its_own_process("a_client_is_handed_over_as_it_connects") {
        return;
    }
    let (mut event_loop, token) =
        looping(ListeningSocketSource::bind(Path::new(RUNTIME), "atomos-0").expect("bound"));
    let mut seen = Seen::new();
    let _first = UnixStream::connect("atomos-0").expect("a client connected");
    let _second = UnixStream::connect("atomos-0").expect("a client connected");
    dispatched(&mut event_loop, &mut seen, |seen| clients(seen) == 2);
    assert_eq!(seen.len(), 2, "{seen:?}");
    // Each names the process that connected it -- this one -- as its
    // caller, read once: by its number (SO_PEERCRED) and by a pidfd
    // (SO_PEERPIDFD), whose `Pid:` the kernel's fdinfo gives.
    for accepted in &seen {
        let Accepted::Client {
            caller: Ok(caller), ..
        } = accepted
        else {
            panic!("a client with its caller: {accepted:?}");
        };
        let process = caller.pidfd().expect("its process's pidfd");
        assert_eq!(pid_of(&process), std::process::id());
        assert_eq!(
            caller
                .pid()
                .map(|pid| pid.as_raw_nonzero().get().unsigned_abs()),
            Some(std::process::id())
        );
    }
    // Taken out of the loop, the socket is dropped with it: no client
    // reaches it any more, and the loop goes on without it.
    event_loop.handle().remove(token).expect("taken out");
    assert!(UnixStream::connect("atomos-0").is_err());
    event_loop
        .dispatch(Some(Duration::ZERO), &mut seen)
        .expect("the loop goes on");
    assert_eq!(seen.len(), 2, "{seen:?}");
}

#[test]
fn a_refused_accept_is_waited_out_and_said_and_the_loop_goes_on() {
    if !in_its_own_process("a_refused_accept_is_waited_out_and_said_and_the_loop_goes_on") {
        return;
    }
    let (mut event_loop, _token) =
        looping(ListeningSocketSource::bind(Path::new(RUNTIME), "atomos-0").expect("bound"));
    let mut seen = Seen::new();
    let mut exhausted = Exhausted::new();
    let _waiting = exhausted.connect("atomos-0");
    dispatched(&mut event_loop, &mut seen, |seen| refusals(seen) >= 3);
    // Each failure waits twice as long as the one before, and the first,
    // second and fourth are said.
    for (number, refused) in seen.iter().enumerate().take(3) {
        let Accepted::Refused { pause, said } = refused else {
            panic!("a refusal expected: {refused:?}");
        };
        assert_eq!(*pause, FIRST_PAUSE * (1 << number), "{refused:?}");
        if number == 2 {
            assert_eq!(said, &None);
        } else {
            {
                let (priority, message, line) = said.as_ref().expect("the failure said");
                assert_eq!(*priority, Priority::Error);
                assert_eq!(*message, &CONNECTION_NOT_ACCEPTED);
                let times = number + 1;
                assert!(
                    line.starts_with(&format!(
                        "atomos-0: a connection could not be accepted, {times} time(s) in a row: "
                    )),
                    "{line}"
                );
                assert!(
                    line.ends_with(&format!("asked again in {} ms", pause.as_millis())),
                    "{line}"
                );
            }
        }
    }
    // Descriptors free again, the waiting client is taken, and the run's end
    // said before it.
    drop(exhausted);
    dispatched(&mut event_loop, &mut seen, |seen| clients(seen) == 1);
    let failed = refusals(&seen);
    let ended = &seen[seen.len() - 2];
    assert!(
        matches!(ended, Accepted::Resumed((Priority::Info, message, line))
            if *message == &ACCEPTING_AGAIN && *line == format!("atomos-0: accepting again, after {failed} failure(s) in a row")),
        "{ended:?}"
    );
    // And the next client is taken as any is.
    let _next = UnixStream::connect("atomos-0").expect("a client connected");
    dispatched(&mut event_loop, &mut seen, |seen| clients(seen) == 2);
    assert!(matches!(seen.last(), Some(Accepted::Client { .. })));
    assert!(matches!(seen[seen.len() - 2], Accepted::Client { .. }));
}

/// Verifies: decision 0149's amendment of 2026-12-23, "No API without a
/// caller" (a source leaves by its `PostAction` or by `remove`, whole).
/// Technique: state transition, removed while it waits. Oracle:
/// specification, nothing handed over after.
#[test]
fn a_socket_taken_out_of_the_loop_while_it_waits_takes_its_pause_with_it() {
    if !in_its_own_process("a_socket_taken_out_of_the_loop_while_it_waits_takes_its_pause_with_it")
    {
        return;
    }
    let (mut event_loop, token) =
        looping(ListeningSocketSource::bind(Path::new(RUNTIME), "atomos-0").expect("bound"));
    let mut seen = Seen::new();
    let mut exhausted = Exhausted::new();
    let _waiting = exhausted.connect("atomos-0");
    dispatched(&mut event_loop, &mut seen, |seen| refusals(seen) == 1);
    // Taken out while its pause runs, the socket leaves with its pause: the
    // pause never ends in the loop, so nothing more is handed over, and no
    // client reaches the socket once descriptors are free again.
    event_loop.handle().remove(token).expect("taken out");
    drop(exhausted);
    assert!(UnixStream::connect("atomos-0").is_err());
    event_loop
        .dispatch(Some(FIRST_PAUSE * 2), &mut seen)
        .expect("the loop goes on");
    assert_eq!(seen.len(), 1, "{seen:?}");
}

#[test]
fn a_connection_taken_with_the_last_descriptor_is_handed_over_and_only_a_waiting_one_refused() {
    // Boundary: one descriptor left for the accepted connection. Linux takes
    // the descriptor before it looks for a connection, so the readiness's
    // next accept(2) fails with EMFILE though none waits. Oracle: the
    // connections the test made -- one connection, one client and no
    // refusal; a second while none is left, refused once.
    if !in_its_own_process(
        "a_connection_taken_with_the_last_descriptor_is_handed_over_and_only_a_waiting_one_refused",
    ) {
        return;
    }
    let (mut event_loop, _token) =
        looping(ListeningSocketSource::bind(Path::new(RUNTIME), "atomos-0").expect("bound"));
    let mut seen = Seen::new();
    let mut exhausted = Exhausted::new();
    let _first = exhausted.connect("atomos-0");
    drop(exhausted.taken.pop());
    dispatched(&mut event_loop, &mut seen, |seen| clients(seen) == 1);
    event_loop
        .dispatch(Some(Duration::ZERO), &mut seen)
        .expect("the loop goes on");
    // The client, and nothing else: no connection waited after it.
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(matches!(seen[0], Accepted::Client { .. }), "{seen:?}");
    // A connection that waits while none is left is refused, the first of
    // its run: the readiness's first accept(2) found it.
    let _second = exhausted.connect("atomos-0");
    dispatched(&mut event_loop, &mut seen, |seen| refusals(seen) == 1);
    let Accepted::Refused {
        pause,
        said: Some((Priority::Error, message, line)),
    } = &seen[1]
    else {
        panic!("the refusal said: {seen:?}");
    };
    assert_eq!(*pause, FIRST_PAUSE);
    assert_eq!(*message, &CONNECTION_NOT_ACCEPTED);
    assert!(
        line.starts_with("atomos-0: a connection could not be accepted, 1 time(s) in a row: "),
        "{line}"
    );
    // Taken once a descriptor is free, the run of one said ended.
    drop(exhausted);
    dispatched(&mut event_loop, &mut seen, |seen| clients(seen) == 2);
    assert!(
        matches!(&seen[2], Accepted::Resumed((Priority::Info, message, line))
            if *message == &ACCEPTING_AGAIN && line == "atomos-0: accepting again, after 1 failure(s) in a row"),
        "{seen:?}"
    );
    assert!(matches!(seen[3], Accepted::Client { .. }), "{seen:?}");
}

/// A source the socket is one part of, as a compositor may join it with
/// another: each event goes to both, and each tells its own from the
/// other's by the token. The other is a timer that fires every quarter of
/// the socket's shortest pause, so that it fires while the socket waits;
/// it is registered first, as the loop counts the tokens of a source from
/// nought at each registration, so that its token stays its own however
/// many the socket takes.
struct Beside {
    socket: ListeningSocketSource,
    other: Timer,
    /// What the socket answered each event of the other's.
    answered: Rc<RefCell<Vec<PostAction>>>,
}

impl EventSource for Beside {
    type Event = Accepted;
    type Ret = ();
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Accepted),
    {
        let mut fired = false;
        self.other.process_events(readiness, token, |_| {
            fired = true;
            TimeoutAction::ToDuration(FIRST_PAUSE / 4)
        })?;
        let answered = self
            .socket
            .process_events(readiness, token, &mut callback)?;
        if fired {
            self.answered.borrow_mut().push(answered);
            return Ok(PostAction::Continue);
        }
        Ok(answered)
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.other.register(poll, token_factory)?;
        self.socket.register(poll, token_factory)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.other.reregister(poll, token_factory)?;
        self.socket.reregister(poll, token_factory)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.socket.unregister(poll)?;
        self.other.unregister(poll)
    }
}

/// An event loop with the socket beside a timer, and what the socket
/// answered the timer's events.
fn beside() -> (EventLoop<Seen>, Rc<RefCell<Vec<PostAction>>>) {
    let answered = Rc::new(RefCell::new(Vec::new()));
    let event_loop = EventLoop::<Seen>::new().expect("an event loop");
    event_loop
        .handle()
        .insert_source(
            Beside {
                socket: ListeningSocketSource::bind(Path::new(RUNTIME), "atomos-0").expect("bound"),
                other: Timer::from_duration(Duration::ZERO),
                answered: answered.clone(),
            },
            |accepted, seen: &mut Seen| seen.push(accepted),
        )
        .expect("the sources in the loop");
    (event_loop, answered)
}

#[test]
fn an_event_of_another_source_is_passed_over() {
    if !in_its_own_process("an_event_of_another_source_is_passed_over") {
        return;
    }
    let (mut event_loop, answered) = beside();
    let mut seen = Seen::new();
    let deadline = Instant::now() + Timeout::Answer.duration();
    while answered.borrow().len() < 3 {
        assert!(Instant::now() < deadline, "the other source never fired");
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut seen)
            .expect("the loop goes on");
    }
    assert!(
        answered
            .borrow()
            .iter()
            .all(|action| *action == PostAction::Continue)
    );
    assert!(seen.is_empty(), "{seen:?}");
}

#[test]
fn an_event_of_another_source_while_the_socket_waits_is_passed_over() {
    if !in_its_own_process("an_event_of_another_source_while_the_socket_waits_is_passed_over") {
        return;
    }
    let (mut event_loop, answered) = beside();
    let mut seen = Seen::new();
    let mut exhausted = Exhausted::new();
    let _waiting = exhausted.connect("atomos-0");
    dispatched(&mut event_loop, &mut seen, |seen| refusals(seen) >= 3);
    drop(exhausted);
    dispatched(&mut event_loop, &mut seen, |seen| clients(seen) == 1);
    // The timer fired through the pauses, and the socket, waiting, took
    // none of its events for its own.
    assert!(answered.borrow().len() > 3, "{:?}", answered.borrow());
    assert!(
        answered
            .borrow()
            .iter()
            .all(|action| *action == PostAction::Continue)
    );
}

/// What a sandbox's socket handed the loop, in order.
type ContextSeen = Vec<Accepted>;

/// An app id a launcher may give that would break a line written raw: a
/// line feed and a forged field after it, a control sequence, and a
/// bidirectional mark.
const FORGED_ID: &str = "org.example\nATOMOS_FORGED=1\x1b[2J\u{202e}";

/// Verifies: REQ-COMPOSITOR-4. Technique: scenario (a sandbox's socket out
/// of descriptors, then free again), with a forged app id. Oracle:
/// specification (the backoff's lines name the socket by its app's id in
/// the one quoted form, each one line).
#[test]
fn a_sandbox_s_socket_waits_out_a_refused_accept_as_the_public_one_does() {
    use std::os::fd::AsFd as _;
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixListener};

    use atomos_wayland::access::Access;
    use atomos_wayland::security_context::ContextListenerSource;
    use atomos_wayland_protocols::role::ShellRole;
    use atomos_wayland_protocols::security_context::client::wp_security_context_manager_v1::WpSecurityContextManagerV1;

    if !in_its_own_process("a_sandbox_s_socket_waits_out_a_refused_accept_as_the_public_one_does") {
        return;
    }
    // A context made by the launcher and committed, its socket in a loop.
    let mut world =
        common::World::<common::server::Server>::served_as(Access::Shell(ShellRole::Launcher));
    let manager = world.bind::<WpSecurityContextManagerV1>(1);
    let address =
        SocketAddr::from_abstract_name(format!("atomos-wayland-sandbox-{}", std::process::id()))
            .expect("an abstract name");
    let listener = UnixListener::bind_addr(&address).expect("a listener");
    let (_kept, handed) = UnixStream::pair().expect("a pair");
    let context = manager.create_listener(listener.as_fd(), handed.as_fd(), &world.queue(), ());
    context.set_app_id(common::wire(FORGED_ID));
    context.commit();
    world.assert_served();
    let source = ContextListenerSource::new(world.server.contexts.remove(0));
    let name = r#"the sandbox's socket of app="org.example\nATOMOS_FORGED=1\x1b[2J\u{202e}""#;
    assert_eq!(source.name(), name);
    let mut event_loop = EventLoop::<ContextSeen>::new().expect("an event loop");
    event_loop
        .handle()
        .insert_source(source, |(accepted, _identity), seen: &mut ContextSeen| {
            seen.push(accepted);
        })
        .expect("the source in the loop");
    let mut seen = ContextSeen::new();
    // Out of descriptors: the accept is refused, the socket waits and asks
    // again, registered again each time.
    let mut exhausted = Exhausted::new();
    drop(exhausted.taken.pop());
    let _waiting = UnixStream::connect_addr(&address).expect("a client connected");
    dispatched(&mut event_loop, &mut seen, |seen| refusals(seen) >= 2);
    let Accepted::Refused { said, .. } = &seen[0] else {
        panic!("a refusal expected: {seen:?}");
    };
    let (_, _, line) = said.as_ref().expect("the first failure said");
    assert!(
        line.starts_with(&format!("{name}: a connection could not be accepted")),
        "{line}"
    );
    assert!(!line.contains('\n'), "{line}");
    // Descriptors free again: the waiting client is taken, and the socket
    // said to accept again, by the same name.
    drop(exhausted);
    dispatched(&mut event_loop, &mut seen, |seen| clients(seen) == 1);
    let resumed = seen
        .iter()
        .find_map(|accepted| match accepted {
            Accepted::Resumed((_, _, line)) => Some(line),
            _ => None,
        })
        .expect("accepting again said");
    assert!(
        resumed.starts_with(&format!("{name}: accepting again")),
        "{resumed}"
    );
    assert!(!resumed.contains('\n'), "{resumed}");
}
