// SPDX-License-Identifier: Apache-2.0

//! The console raced for by a process of the person's, and a compositor
//! taken over in the session's own unit: the parts the desktop's QEMU test
//! of decision 0293's rule 2 hands its machine (`atomos-cli`,
//! `tests/acceptance/graphics_device.rs`), this target's program built by
//! `cargo test --no-run` as the kit's other programs for a machine are, the
//! part it plays named in [`PART`] and its words on its command line:
//!
//! - `racer <console> <seconds> <kill>`: a child of its own, the leader
//!   of a session of its own with no controlling terminal, opens the
//!   console for reading and writing without `O_NOCTTY` over and over for
//!   `seconds` -- were the console no session's, the kernel would make it
//!   the child's terminal -- and asks a switch to the first console each
//!   time (`VT_ACTIVATE` 1, which switches nothing), which the kernel grants
//!   a process whose terminal the console is alone; it says whether it took
//!   the console. Where `kill` is a process's name, not `none`, the racer
//!   finds every process of that name of its own user among `/proc` a
//!   second into the race and ends it with `SIGKILL` -- the person's own
//!   compositor, `atomos-composit`, which runs in her name --, and fails
//!   where it finds none.
//! - `stand-in <way> <console>`: what runs in the compositor's place in
//!   the session's unit, one of the two ways `way` names that let the
//!   console go to the person's processes while the compositor held it
//!   (block consolekept's measurements). It says `READY=1` as the
//!   compositor says it once it serves -- the unit is of `Type=notify` --
//!   and asks logind on the system bus. `give-up` has logind take control
//!   of the session, opens the console without `O_NOCTTY` as its session's
//!   leader, gives up the controlling terminal its standard input would be
//!   (`TIOCNOTTY`) and asks a switch on it; `release` ends what its unit
//!   started beside it -- `(sd-pam)`, the session's PAM process, which held
//!   a descriptor of the console --, has logind take control and release
//!   it, which closes logind's descriptor of the console, says whether a
//!   descriptor of its own leads to a console, and has logind take control
//!   again. It then says it is done and waits for its unit's stop --
//!   where systemd watches the unit, as it watches the compositor's, saying
//!   `WATCHDOG=1` every half of the watchdog's time meanwhile, as the
//!   compositor does.
//!
//! Each line it says is a line of its own on standard output. Where no
//! part is named, its tests run: each part played against a
//! pseudo-terminal in the console's place, and logind and the bus of the
//! test's own -- among them the kernel's own answer to `TIOCNOTTY`, which
//! the parts ask, by a part of its own, `given-up`.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::io::{BufRead, BufReader};
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime};

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_journal::notify::{self, Systemd};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{Mode, OFlags, TerminalFd, ioctl_tiocnotty, ioctl_vt_activate, open};
use atomos_syscall::process::{PidfdFlags, getuid, pidfd_open, pidfd_send_signal, setsid};
use atomos_syscall::pseudo_terminal::PseudoTerminal;
use atomos_syscall::signal::{Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::logind::{self, Logind, Session, State};
use atomos_testkit::run::{self, Run};
use atomos_testkit::said_lines;
use atomos_testkit::timeout::Timeout;

/// The variable that names the part the program plays: `racer`,
/// `stand-in`, and the parts they and the tests start, `racing`, `holder`
/// and `given-up`.
const PART: &str = "ATOMOS_CONSOLE_RACE";

/// The console the racer asks to switch to: the first, which is in front
/// whenever the person's session is, so that a switch granted moves
/// nothing.
const FIRST_CONSOLE: u32 = 1;

/// How long a call of logind's is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// The caller's own session, as logind names it to anybody in one.
const OWN_SESSION: &str = "/org/freedesktop/login1/session/auto";

fn main() -> ExitCode {
    let Some(part) = std::env::var_os(PART) else {
        return atomos_test_harness::main(Threads::Asked, |_| trials());
    };
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match (part.to_str(), words.as_slice()) {
        (Some("racer"), [console, seconds, kill]) => racer(console, seconds, kill),
        (Some("racing"), [console, seconds]) => racing(console, seconds),
        (Some("holder"), [console]) => holder(console),
        (Some("given-up"), [terminal]) => given_up(terminal),
        (Some("stand-in"), [way @ ("give-up" | "release"), console]) => stand_in(way, console),
        _ => {
            say(format_args!(
                "console race: no part {} with the words {words:?}",
                part.display()
            ));
            ExitCode::FAILURE
        }
    }
}

/// `line` said, a line of its own on standard output: what the part tells
/// whoever started it -- the test, over SSH, or the journal of its unit.
#[expect(
    clippy::print_stdout,
    reason = "a test program's own lines, which the test that started it reads, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn say(line: impl Display) {
    println!("{line}");
}

/// How far into the race the racer ends the processes `kill` names: the
/// race run beside them first, and then without them, as the racer of block
/// consolekept ended her compositor a second in.
const INTO_THE_RACE: Duration = Duration::from_secs(1);

/// The most a process's name holds: the kernel keeps its first 15 bytes
/// (`TASK_COMM_LEN` less its end, `proc_pid_comm(5)`), so that a longer name
/// is no process's.
const NAME_LENGTH: usize = 15;

/// The racer: its child racing for `console` for `seconds`, its lines said
/// as they come, and, where `kill` is a name and not `none`, every process
/// of its own user of that name ended [`INTO_THE_RACE`] after its child
/// began -- found by the racer itself among `/proc`, as a process of the
/// person's finds her compositor. It ends as its child did, and fails where
/// it found none to end or could not end one: a racer that ended nothing
/// never says the console held against a compositor gone.
fn racer(console: &str, seconds: &str, kill: &str) -> ExitCode {
    let mut ending = (kill != "none").then_some(kill);
    if ending.is_some_and(|name| name.is_empty() || name.len() > NAME_LENGTH) {
        say(format_args!(
            "racer: {kill:?} is no process's name: one of 1 to {NAME_LENGTH} bytes"
        ));
        return ExitCode::FAILURE;
    }
    let started = run::command("/proc/self/exe")
        .env(PART, "racing")
        .args([console, seconds])
        .stdout(Stdio::piped())
        .spawn();
    let mut child = match started {
        Ok(child) => child,
        Err(error) => {
            say(format_args!(
                "racer: its child: {}",
                atomos_error::said(&error)
            ));
            return ExitCode::FAILURE;
        }
    };
    let racing = child.id();
    let (sending, lines) = mpsc::channel();
    let output = child.stdout.take().map(BufReader::new);
    std::thread::spawn(move || {
        for line in output
            .into_iter()
            .flat_map(BufRead::lines)
            .map_while(Result::ok)
        {
            if sending.send(line).is_err() {
                return;
            }
        }
    });
    let mut ended_well = true;
    let mut due: Option<Instant> = None;
    loop {
        let heard = match (due, ending) {
            (Some(due), Some(_)) => {
                lines.recv_timeout(due.saturating_duration_since(Instant::now()))
            }
            _ => lines.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match heard {
            Ok(line) => {
                say(&line);
                due.get_or_insert_with(|| Instant::now() + INTO_THE_RACE);
            }
            Err(RecvTimeoutError::Timeout) => {
                if let Some(name) = ending.take() {
                    ended_well &= ended_hers(name, racing);
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    if let Some(name) = ending {
        say(format_args!(
            "racer: the race ended before any {name} of its user's was looked for"
        ));
        ended_well = false;
    }
    match child.wait() {
        Ok(status) if status.success() && ended_well => ExitCode::SUCCESS,
        Ok(status) if status.success() => ExitCode::FAILURE,
        Ok(status) => {
            say(format_args!("racer: its child ended {status}"));
            ExitCode::FAILURE
        }
        Err(error) => {
            say(format_args!(
                "racer: its child: {}",
                atomos_error::said(&error)
            ));
            ExitCode::FAILURE
        }
    }
}

/// Every process named `name` whose real user is the racer's own -- the
/// racer and its child `racing` aside --, found among `/proc` and ended with
/// `SIGKILL` through a descriptor of it, which names that process however
/// long the signal takes: each said, and whether there was one and each
/// was ended.
fn ended_hers(name: &str, racing: u32) -> bool {
    let listed = match std::fs::read_dir("/proc") {
        Ok(listed) => listed,
        Err(error) => {
            say(format_args!(
                "racer: cannot list the processes: {}",
                atomos_error::said(&error)
            ));
            return false;
        }
    };
    let (own, user) = (std::process::id(), getuid().as_raw());
    let mut looked = 0_usize;
    let mut found = Vec::new();
    for entry in listed.map_while(Result::ok) {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        looked += 1;
        if pid == own || pid == racing {
            continue;
        }
        let read =
            |what: &str| std::fs::read_to_string(entry.path().join(what)).unwrap_or_default();
        if is_hers((&read("comm"), &read("status")), name, user) {
            found.push(pid);
        }
    }
    if found.is_empty() {
        say(format_args!(
            "racer: no {name} of its user's among {looked} processes"
        ));
        return false;
    }
    // Each ended, whatever the one before it answered.
    found.into_iter().filter(|&pid| !ended(pid, name)).count() == 0
}

/// Whether a process whose `comm` and `status` files say what they do is
/// named `name` and is `user`'s, its real user as `status`'s `Uid:` line
/// says it first (`proc_pid_status(5)`).
fn is_hers((comm, status): (&str, &str), name: &str, user: u32) -> bool {
    let real = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .and_then(|id| id.parse::<u32>().ok());
    comm.strip_suffix('\n').unwrap_or(comm) == name && real == Some(user)
}

/// `pid`, named `name`, ended with `SIGKILL` through a descriptor of it:
/// whether it was, said.
fn ended(pid: u32, name: &str) -> bool {
    let outcome = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Errno::SRCH)
        .and_then(|process| pidfd_open(process, PidfdFlags::empty()))
        .and_then(|process| pidfd_send_signal(process.as_fd(), Signal::KILL));
    match outcome {
        Ok(()) => {
            say(format_args!(
                "racer: ended its user's {name} {pid} at uptime {}",
                uptime()
            ));
            true
        }
        Err(error) => {
            say(format_args!(
                "racer: could not end its user's {name} {pid}: {}",
                atomos_error::said(&error)
            ));
            false
        }
    }
}

/// The racer's child: `SIGHUP` blocked -- a terminal it took and lost
/// would end it before it said so --, a session of its own, and the race.
fn racing(console: &str, seconds: &str) -> ExitCode {
    let Ok(seconds) = seconds.parse::<u64>() else {
        say(format_args!("racer: {seconds:?} is no count of seconds"));
        return ExitCode::FAILURE;
    };
    if let Err(error) = hang_ups_blocked().and_then(|()| setsid().map(drop)) {
        say(format_args!(
            "racer: no session of its own: {}",
            atomos_error::said(&error)
        ));
        return ExitCode::FAILURE;
    }
    say(format_args!(
        "racer: racing for {console} from uptime {}",
        uptime()
    ));
    let end = Instant::now() + Duration::from_secs(seconds);
    // Each kind of refusal met, with how often: which came last tells only
    // who closed first, so the race says every kind and never the order.
    let (mut tries, mut opened) = (0_u64, 0_u64);
    let mut refused = BTreeMap::<String, u64>::new();
    while Instant::now() < end {
        tries += 1;
        let file = match opened_without_noctty(console) {
            Ok(file) => file,
            Err(error) => {
                *refused
                    .entry(format!("open: {}", atomos_error::said(&error)))
                    .or_default() += 1;
                continue;
            }
        };
        opened += 1;
        let switch = answered(asked_of(&file, Asked::Switch));
        let terminal = own_session().1;
        // A terminal is a device's number above nought; what could not be
        // read is none.
        if terminal.parse::<u64>().is_ok_and(|number| number != 0) || switch == "accepted" {
            say(format_args!(
                "racer: took {console} (tty_nr {terminal}) at uptime {} after {tries} tries; \
                 VT_ACTIVATE {switch}",
                uptime()
            ));
            return ExitCode::SUCCESS;
        }
        *refused.entry(format!("VT_ACTIVATE {switch}")).or_default() += 1;
    }
    let refused: Vec<String> = refused
        .iter()
        .map(|(kind, count)| format!("{kind} x{count}"))
        .collect();
    say(format_args!(
        "racer: never took {console} in {tries} tries ({opened} opened) until uptime {}, \
         refused as: {}",
        uptime(),
        refused.join("; ")
    ));
    ExitCode::SUCCESS
}

/// `console` opened for reading and writing as the standard library opens
/// a file, without `O_NOCTTY`: a session's leader with no terminal takes
/// a terminal no session holds so.
fn opened_without_noctty(console: &str) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(console)
}

/// A session of its own whose terminal `console` is, held until the
/// process is ended: the console another session holds, as the console's
/// holder holds a machine's.
fn holder(console: &str) -> ExitCode {
    let held = hang_ups_blocked()
        .and_then(|()| setsid().map(drop))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|()| opened_without_noctty(console).map_err(|error| atomos_error::said(&error)));
    match held {
        Ok(_console) => {
            say(format_args!(
                "holder: holds {console} (tty_nr {})",
                own_session().1
            ));
            waited_for_the_end()
        }
        Err(why) => {
            say(format_args!("holder: cannot hold {console}: {why}"));
            ExitCode::FAILURE
        }
    }
}

/// A session of its own whose terminal `terminal` becomes, given up, and
/// asked to be given up once more: its terminal before, the first answer,
/// its terminal after and the second answer, said as one line.
fn given_up(terminal: &str) -> ExitCode {
    let opened = hang_ups_blocked()
        .and_then(|()| setsid().map(drop))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|()| opened_without_noctty(terminal).map_err(|error| atomos_error::said(&error)));
    let side = match opened {
        Ok(side) => side,
        Err(why) => {
            say(format_args!("given-up: cannot hold {terminal}: {why}"));
            return ExitCode::FAILURE;
        }
    };
    let held = own_session().1;
    let first = answered(asked_of(&side, Asked::GiveUp));
    let after = own_session().1;
    let again = answered(asked_of(&side, Asked::GiveUp));
    say(format_args!(
        "given-up: held tty_nr {held}; TIOCNOTTY {first}; then tty_nr {after}; again TIOCNOTTY \
         {again}"
    ));
    ExitCode::SUCCESS
}

/// The kernel's `answer` to a request of [`asked_of`], as the parts say it:
/// `accepted`, or `refused:` and why.
fn answered(answer: Result<(), Errno>) -> String {
    match answer {
        Ok(()) => "accepted".to_owned(),
        Err(error) => format!("refused: {}", atomos_error::said(&error)),
    }
}

/// Nothing more, until the process is ended: the unit's stop, or the test.
fn waited_for_the_end() -> ExitCode {
    loop {
        std::thread::park();
    }
}

/// What the stand-in of `way` says: `what`, beside its session, its
/// terminal and the time, as one line.
fn stood(way: &str, what: impl Display) {
    let (session, terminal) = own_session();
    let at = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    say(format_args!(
        "stand-in {way}: {what} (session {session}, tty_nr {terminal}, at {at})"
    ));
}

/// The compositor's stand-in, the `way` it names, `console` the session's.
fn stand_in(way: &str, console: &str) -> ExitCode {
    let step = |what: &dyn Display| stood(way, what);
    if let Err(error) = hang_ups_blocked() {
        step(&format_args!(
            "SIGHUP not blocked: {}",
            atomos_error::said(&error)
        ));
        return ExitCode::FAILURE;
    }
    step(&format_args!(
        "runs in the compositor's place, pid {}",
        std::process::id()
    ));
    // systemd as the unit names it, told by the one sender, whose refusal
    // is said: a stand-in systemd never heard would hold its start. An empty
    // socket is none -- the sender sends nothing to it, and says so well.
    let Some(socket) = Systemd::of_the_process()
        .socket
        .filter(|socket| !socket.is_empty())
    else {
        step(&"no NOTIFY_SOCKET: the session's unit is of Type=notify");
        return ExitCode::FAILURE;
    };
    if let Err(error) = notify::notify(Some(&socket), "READY=1") {
        step(&format_args!(
            "READY=1 not said: {}",
            atomos_error::said(&error)
        ));
        return ExitCode::FAILURE;
    }
    step(&"said READY=1");
    let address = std::env::var("DBUS_SYSTEM_BUS_ADDRESS");
    let address = address
        .as_deref()
        .unwrap_or(atomos_dbus::address::SYSTEM_BUS);
    let mut bus = match Connection::open(address, PATIENCE) {
        Ok(bus) => bus,
        Err(error) => {
            step(&format_args!(
                "cannot reach the system bus: {}",
                atomos_error::said(&error)
            ));
            return ExitCode::FAILURE;
        }
    };
    if way == "give-up" {
        gives_up(&mut bus, console, &step);
    } else {
        releases(&mut bus, console, &step);
    }
    step(&"done");
    alive_until_its_stop(&socket, &step)
}

/// The stand-in once done, until its unit stops it: parked where systemd
/// does not watch the unit; where it does (`WATCHDOG_USEC`) -- the
/// session's unit watches its compositor --, `WATCHDOG=1` told on `socket`
/// every half of the watchdog's time, as the compositor it stands for
/// tells it, and the unit's stop, `SIGTERM`, waited for on a signalfd
/// meanwhile: a stand-in systemd ended for want of the word would end the
/// session in the middle of the race, where a compositor taken over keeps
/// it alive. `step` says what failed.
fn alive_until_its_stop(socket: &str, step: &dyn Fn(&dyn Display)) -> ExitCode {
    let Some(watchdog) = Systemd::of_the_process().watchdog else {
        return waited_for_the_end();
    };
    let signals = SignalSet::empty().with(Signal::TERM).and_then(|terminate| {
        pthread_sigmask(Masking::Block, terminate)?;
        signalfd(terminate, SignalfdFlags::CLOEXEC)
    });
    let signals = match signals {
        Ok(signals) => signals,
        Err(error) => {
            step(&format_args!(
                "its stop cannot be waited for: {}",
                atomos_error::said(&error)
            ));
            return ExitCode::FAILURE;
        }
    };
    let beat = Timespec::from(watchdog / 2);
    loop {
        match poll(&mut [PollFd::new(&signals, PollFlags::IN)], Some(&beat)) {
            Ok(0) => {
                if let Err(error) = notify::notify(Some(socket), "WATCHDOG=1") {
                    step(&format_args!(
                        "WATCHDOG=1 not said: {}",
                        atomos_error::said(&error)
                    ));
                    return ExitCode::FAILURE;
                }
            }
            Ok(_) => return ExitCode::SUCCESS,
            Err(Errno::INTR) => {}
            Err(error) => {
                step(&format_args!(
                    "its stop cannot be waited for: {}",
                    atomos_error::said(&error)
                ));
                return ExitCode::FAILURE;
            }
        }
    }
}

/// The `give-up` way: control taken, the console opened, the terminal its
/// standard input would be given up, and a switch asked on it.
fn gives_up(bus: &mut Connection, console: &str, step: &dyn Fn(&dyn Display)) {
    step(&format_args!(
        "TakeControl {}",
        asked_of_logind(bus, "TakeControl", vec![false.into()])
    ));
    match opened_without_noctty(console) {
        Ok(_opened) => step(&format_args!("opened {console} without O_NOCTTY")),
        Err(error) => step(&format_args!(
            "cannot open {console}: {}",
            atomos_error::said(&error)
        )),
    }
    let input = std::io::stdin();
    match asked_of(input.as_fd(), Asked::GiveUp) {
        Ok(()) => step(&"TIOCNOTTY gave its terminal up"),
        Err(error) => step(&format_args!(
            "TIOCNOTTY refused: {}",
            atomos_error::said(&error)
        )),
    }
    match asked_of(input.as_fd(), Asked::Switch) {
        Ok(()) => step(&"VT_ACTIVATE accepted"),
        Err(error) => step(&format_args!(
            "VT_ACTIVATE refused: {}",
            atomos_error::said(&error)
        )),
    }
}

/// The `release` way: what its unit started beside it ended, control taken
/// and released, its descriptors said, and control taken again.
fn releases(bus: &mut Connection, console: &str, step: &dyn Fn(&dyn Display)) {
    let beside = run::children(std::process::id());
    if beside.is_empty() {
        step(&"found no (sd-pam) of its session");
    } else {
        let ended: Vec<String> = beside
            .into_iter()
            .map(|pid| {
                match pidfd_open(pid, PidfdFlags::empty())
                    .and_then(|process| pidfd_send_signal(process.as_fd(), Signal::KILL))
                {
                    Ok(()) => pid.as_raw_nonzero().to_string(),
                    Err(error) => {
                        format!("{} ({})", pid.as_raw_nonzero(), atomos_error::said(&error))
                    }
                }
            })
            .collect();
        step(&format_args!("ended (sd-pam) {}", ended.join(" ")));
    }
    step(&format_args!(
        "TakeControl {}",
        asked_of_logind(bus, "TakeControl", vec![false.into()])
    ));
    step(&format_args!(
        "ReleaseControl {}",
        asked_of_logind(bus, "ReleaseControl", Vec::new())
    ));
    step(&consoles_held(console));
    step(&format_args!(
        "TakeControl again {}",
        asked_of_logind(bus, "TakeControl", vec![false.into()])
    ));
}

/// logind's `member` of the caller's own session asked with `body`:
/// `returned`, or `failed:` and why.
fn asked_of_logind(bus: &mut Connection, member: &str, body: Vec<Value>) -> String {
    let answered = Message::method_call(OWN_SESSION, member)
        .and_then(|call| call.with_interface(logind::SESSION))
        .and_then(|call| call.with_destination(logind::NAME.word()))
        .and_then(|call| call.with_body(body))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|call| {
            bus.call(&call, PATIENCE)
                .map_err(|error| atomos_error::said(&error))
        });
    match answered {
        Ok(_) => "returned".to_owned(),
        Err(why) => format!("failed: {why}"),
    }
}

/// What the process's descriptors lead to, said by whether one is a
/// console: `console`, a virtual console or the system's console.
fn consoles_held(console: &str) -> String {
    let listed = match std::fs::read_dir("/proc/self/fd") {
        Ok(listed) => listed,
        Err(error) => {
            return format!(
                "cannot list its descriptors: {}",
                atomos_error::said(&error)
            );
        }
    };
    let mut descriptors: Vec<(u32, String)> = listed
        .map_while(Result::ok)
        .filter_map(|entry| {
            let number = entry.file_name().to_str()?.parse().ok()?;
            let target = std::fs::read_link(entry.path()).ok()?;
            Some((number, target.to_string_lossy().into_owned()))
        })
        .collect();
    descriptors.sort();
    let named = |(number, target): &(u32, String)| format!("{number} {target}");
    let consoles: Vec<String> = descriptors
        .iter()
        .filter(|(_, target)| is_a_console(target, console))
        .map(named)
        .collect();
    if consoles.is_empty() {
        let all: Vec<String> = descriptors.iter().map(named).collect();
        format!("holds no console among its descriptors: {}", all.join(", "))
    } else {
        format!("holds a console: {}", consoles.join(", "))
    }
}

/// Whether `target`, where a descriptor leads, is `console`, a virtual
/// console (`/dev/tty<n>`) or the system's console.
fn is_a_console(target: &str, console: &str) -> bool {
    target == console
        || target == "/dev/console"
        || target.strip_prefix("/dev/tty").is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// What a process of the person's asks of a terminal it holds.
#[derive(Clone, Copy)]
enum Asked {
    /// `TIOCNOTTY`: the caller's controlling terminal given up.
    GiveUp,
    /// `VT_ACTIVATE` [`FIRST_CONSOLE`]: a switch to the first console.
    Switch,
}

/// `asked` of the terminal `on`, as the kernel answers it: the program's
/// one place for the two requests logind alone makes of atomos's consoles
/// (decision 0293), which every part that races for or gives up a
/// terminal asks through.
#[expect(
    clippy::disallowed_methods,
    reason = "what a process of the person's asks of the console it races for, and a compositor taken over of the terminal it would hold (ci/owners.tsv)"
)]
fn asked_of(on: impl AsFd, asked: Asked) -> Result<(), Errno> {
    let terminal = TerminalFd::of(on.as_fd())?;
    match asked {
        Asked::GiveUp => ioctl_tiocnotty(terminal),
        Asked::Switch => ioctl_vt_activate(terminal, FIRST_CONSOLE),
    }
}

/// `SIGHUP` blocked in the process, whose one thread this is: a session's
/// leader that takes a terminal, or gives one up, is sent it.
fn hang_ups_blocked() -> Result<(), Errno> {
    pthread_sigmask(Masking::Block, SignalSet::empty().with(Signal::HUP)?)?;
    Ok(())
}

/// The process's session and its controlling terminal's device number, as
/// `/proc/self/stat` says them -- `0` for no terminal --, `?` where it
/// cannot be read.
fn own_session() -> (String, String) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<&str> = stat
        .rsplit_once(") ")
        .map_or_default(|(_, fields)| fields.split(' ').collect());
    let field = |index: usize| fields.get(index).map_or("?", |field| *field).to_owned();
    (field(3), field(4))
}

/// The machine's uptime, as `/proc/uptime` says it.
fn uptime() -> String {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|said| said.split(' ').next().map(str::to_owned))
        .unwrap_or_else(|| "?".to_owned())
}

/// The tests: each part played against the host.
fn trials() -> Vec<Trial> {
    vec![
        trial(
            "a_racer_takes_a_console_no_session_holds_and_says_it_took_it",
            a_racer_takes_a_console_no_session_holds_and_says_it_took_it,
        ),
        trial(
            "a_racer_never_takes_a_console_another_session_holds",
            a_racer_never_takes_a_console_another_session_holds,
        ),
        trial(
            "a_racer_ends_its_user_s_process_of_the_name_a_second_into_the_race",
            a_racer_ends_its_user_s_process_of_the_name_a_second_into_the_race,
        ),
        trial(
            "a_racer_that_finds_none_of_the_name_says_so_and_fails",
            a_racer_that_finds_none_of_the_name_says_so_and_fails,
        ),
        trial(
            "a_process_of_the_name_is_the_racer_s_only_where_its_real_user_is",
            a_process_of_the_name_is_the_racer_s_only_where_its_real_user_is,
        ),
        trial(
            "a_racer_asked_to_end_no_process_s_name_is_refused",
            a_racer_asked_to_end_no_process_s_name_is_refused,
        ),
        trial(
            "a_stand_in_says_ready_and_releases_control_and_takes_it_again",
            a_stand_in_says_ready_and_releases_control_and_takes_it_again,
        ),
        trial(
            "a_stand_in_giving_up_finds_no_console_and_no_terminal_to_give_up",
            a_stand_in_giving_up_finds_no_console_and_no_terminal_to_give_up,
        ),
        trial(
            "a_stand_in_releasing_says_the_console_it_holds",
            a_stand_in_releasing_says_the_console_it_holds,
        ),
        trial(
            "a_stand_in_giving_up_opens_a_console_it_finds",
            a_stand_in_giving_up_opens_a_console_it_finds,
        ),
        trial(
            "a_watched_stand_in_says_it_is_alive_until_its_stop",
            a_watched_stand_in_says_it_is_alive_until_its_stop,
        ),
        trial(
            "a_console_is_the_one_asked_the_system_s_or_a_virtual_one",
            a_console_is_the_one_asked_the_system_s_or_a_virtual_one,
        ),
        trial(
            "a_stand_in_with_nobody_to_tell_it_is_ready_says_so_and_ends",
            a_stand_in_with_nobody_to_tell_it_is_ready_says_so_and_ends,
        ),
        trial(
            "a_controlling_terminal_is_given_up_once_and_only_by_its_session",
            a_controlling_terminal_is_given_up_once_and_only_by_its_session,
        ),
        trial(
            "a_part_the_program_does_not_play_is_refused",
            a_part_the_program_does_not_play_is_refused,
        ),
    ]
}

/// The test `body` named `name`: it fails where its body panics.
fn trial(name: &str, body: fn()) -> Trial {
    Trial::test(name, move || {
        body();
        Ok(())
    })
}

/// This program's own file.
fn this_program() -> PathBuf {
    std::env::current_exe().expect("the test's own program")
}

/// This program in `part` with `words`, run to its end within an answer's
/// bound: whether it ended well, and what it said.
fn part_played_to_its_end(part: &str, words: &[&str]) -> (bool, String) {
    let out = Run::new(this_program())
        .env(PART, part)
        .args(words)
        .output()
        .unwrap_or_else(|error| panic!("the {part}: {}", atomos_error::said(&error)));
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// This program in `part` with `words` and `environment` besides, started
/// to live on until the test ends it -- and dying with the thread that
/// started it, the test ended otherwise --, its standard input and its
/// errors nothing, so that none of the test's own descriptors reaches it:
/// the child, and its lines as they come.
fn part_started(
    part: &str,
    words: &[&str],
    environment: &[(&str, &str)],
) -> (Child, Receiver<String>) {
    part_started_as((&this_program(), part), words, environment, Stdio::null())
}

/// [`part_started`], this program started by the path `program` -- a link
/// to it, whose last name the kernel names the process by -- and `input` its
/// standard input.
fn part_started_as(
    (program, part): (&Path, &str),
    words: &[&str],
    environment: &[(&str, &str)],
    input: Stdio,
) -> (Child, Receiver<String>) {
    let mut command = run::orphanless(program);
    command
        .env(PART, part)
        .args(words)
        .envs(environment.iter().copied())
        .stdin(input)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .unwrap_or_else(|error| panic!("the {part}: {}", atomos_error::said(&error)));
    let lines = child.stdout.take().expect("its output");
    let (sending, heard) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(lines).lines().map_while(Result::ok) {
            if sending.send(line).is_err() {
                return;
            }
        }
    });
    (child, heard)
}

/// `child` ended by the test, and waited for.
fn ended_by_the_test(mut child: Child) {
    child.kill().expect("the child ended");
    child.wait().expect("the child waited for");
}

/// The first line of `heard` that begins with `beginning`, within an
/// answer's bound.
fn heard_first(heard: &Receiver<String>, beginning: &str) -> String {
    let until = Instant::now() + Timeout::Answer.duration();
    said_lines::first_matching(heard, |line| line.starts_with(beginning), until)
        .unwrap_or_else(|| panic!("no line {beginning:?} in time"))
}

/// A pseudo-terminal in a console's place, its controlling side held open
/// by the test: the terminal, and its terminal side's path.
fn a_console() -> (PseudoTerminal, String) {
    let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
    let path = terminal.path().to_string_lossy().into_owned();
    (terminal, path)
}

/// What a terminal that is no console answers a switch.
const NO_CONSOLE: &str = "Inappropriate ioctl for device (os error 25)";

/// Verifies: decision 0293's racer says the console taken where it is no
/// session's. Technique: example. Oracle: observation, the racer's own
/// terminal as the kernel says it.
fn a_racer_takes_a_console_no_session_holds_and_says_it_took_it() {
    let (_terminal, console) = a_console();
    let (ended_well, said) = part_played_to_its_end("racer", &[&console, "1", "none"]);
    assert!(ended_well, "{said}");
    let took = said
        .lines()
        .find(|line| line.starts_with(&format!("racer: took {console} (tty_nr ")))
        .unwrap_or_else(|| panic!("the racer never took its console: {said}"));
    // Its terminal is the console, which is asked no switch: it is no
    // virtual console.
    assert!(!took.contains("(tty_nr 0)"), "{took}");
    assert!(
        took.ends_with(&format!("after 1 tries; VT_ACTIVATE refused: {NO_CONSOLE}")),
        "{took}"
    );
}

/// Verifies: the racer never takes a console another session leads, and
/// says how often it tried. Technique: example. Oracle: observation.
fn a_racer_never_takes_a_console_another_session_holds() {
    let (_terminal, console) = a_console();
    let (holding, heard) = part_started("holder", &[&console], &[]);
    let held = heard_first(&heard, "holder: ");
    assert!(
        held.starts_with(&format!("holder: holds {console} (tty_nr "))
            && !held.contains("tty_nr 0)"),
        "{held}"
    );
    let (ended_well, said) = part_played_to_its_end("racer", &[&console, "1", "none"]);
    ended_by_the_test(holding);
    assert!(ended_well, "{said}");
    let never = said
        .lines()
        .find(|line| line.starts_with(&format!("racer: never took {console} in ")))
        .unwrap_or_else(|| panic!("the racer took the held console: {said}"));
    let opened = never
        .split_once(" tries (")
        .and_then(|(_, rest)| rest.split_once(" opened)"))
        .and_then(|(opened, _)| opened.parse::<u64>().ok());
    assert!(opened.is_some_and(|opened| opened > 0), "{never}");
    // Opened each time, it was refused the switch each time, and nothing
    // else.
    assert!(
        never.ends_with(&format!(
            "refused as: VT_ACTIVATE refused: {NO_CONSOLE} x{}",
            opened.unwrap_or_default()
        )),
        "{never}"
    );
}

/// The uptime a racer's line `line` says last, after `at uptime ` or
/// `from uptime `.
fn uptime_said(line: &str) -> f64 {
    line.rsplit_once(" uptime ")
        .and_then(|(_, rest)| rest.split(' ').next())
        .and_then(|uptime| uptime.parse().ok())
        .unwrap_or_else(|| panic!("no uptime in {line:?}"))
}

/// Verifies: the racer finds the process of its own user its last word
/// names among `/proc` and ends it a second into the race, and says so --
/// the compositor ended by a process of the person's, not by an ID handed
/// to it. Technique: example. Oracle: observation, the process's end by
/// `SIGKILL` as its parent waits for it, and the uptimes the racer says.
fn a_racer_ends_its_user_s_process_of_the_name_a_second_into_the_race() {
    use std::os::unix::process::ExitStatusExt as _;
    let at = atomos_testkit::shallow::directory("console-race").expect("a directory");
    let name = format!("held-{}", std::process::id());
    let linked = at.path().join(&name);
    std::os::unix::fs::symlink(this_program(), &linked).expect("a link to the program");
    let (_held, held_console) = a_console();
    let (mut ending, heard) =
        part_started_as((&linked, "holder"), &[&held_console], &[], Stdio::null());
    heard_first(&heard, "holder: holds ");
    let pid = ending.id();
    // The console the process to end holds: raced for in vain while it
    // lives, and taken once it is ended, as the race goes on.
    let console = held_console;
    // Five seconds of race: the end comes a second in and the take after
    // it, with room for a loaded machine's look through /proc; a racer
    // that takes the console ends at once.
    let (ended_well, said) = part_played_to_its_end("racer", &[&console, "5", &name]);
    assert!(ended_well, "{said}");
    let lines: Vec<&str> = said.lines().collect();
    let racing = lines
        .first()
        .filter(|line| line.starts_with("racer: racing for "))
        .unwrap_or_else(|| panic!("{said}"));
    let ended = lines
        .get(1)
        .filter(|line| {
            line.starts_with(&format!("racer: ended its user's {name} {pid} at uptime "))
        })
        .unwrap_or_else(|| panic!("{said}"));
    // A second in, as the uptime says it to the hundredth -- written here,
    // not read from the racer's own constant, so that a racer that ends at
    // once fails.
    assert!(uptime_said(ended) - uptime_said(racing) >= 0.99, "{said}");
    assert!(
        lines
            .get(2)
            .is_some_and(|line| line.starts_with(&format!("racer: took {console} "))),
        "{said}"
    );
    let status = ending.wait().expect("the ended process waited for");
    assert_eq!(status.signal(), Some(Signal::KILL.as_raw()), "{said}");
}

/// Verifies: a racer that finds no process of its user's of the name says
/// so and fails, racing on to its end, rather than passing as though it
/// had ended one. Technique: error guessing. Oracle: observation.
fn a_racer_that_finds_none_of_the_name_says_so_and_fails() {
    let name = format!("none-{}", std::process::id());
    let (_terminal, console) = a_console();
    let (holding, heard) = part_started("holder", &[&console], &[]);
    heard_first(&heard, "holder: holds ");
    let (ended_well, said) = part_played_to_its_end("racer", &[&console, "2", &name]);
    ended_by_the_test(holding);
    assert!(!ended_well, "{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert!(
        lines.get(1).is_some_and(|line| line
            .starts_with(&format!("racer: no {name} of its user's among "))
            && line.ends_with(" processes")),
        "{said}"
    );
    assert!(
        lines
            .last()
            .is_some_and(|line| line.starts_with(&format!("racer: never took {console} in "))),
        "{said}"
    );
}

/// Verifies: a process is the racer's to end where its name is the one
/// asked and its real user is the racer's -- not where only its effective
/// user is, nor where its name only begins so, nor where its user cannot
/// be read. Technique: decision table. Oracle: specification,
/// `proc_pid_status(5)`'s `Uid:` line, real, effective, saved, file system.
fn a_process_of_the_name_is_the_racer_s_only_where_its_real_user_is() {
    let status = |real: u32, effective: u32| {
        format!("Name:\theld\nUmask:\t0022\nUid:\t{real}\t{effective}\t{effective}\t{effective}\n")
    };
    for ((comm, status), hers) in [
        (("held\n", status(1000, 1000)), true),
        (("held", status(1000, 1000)), true),
        (("held\n", status(1000, 0)), true),
        (("held\n", status(0, 1000)), false),
        (("helder\n", status(1000, 1000)), false),
        (("hel\n", status(1000, 1000)), false),
        (("held\n", "Name:\theld\n".to_owned()), false),
        (("held\n", "Uid:\tnobody\n".to_owned()), false),
    ] {
        assert_eq!(
            is_hers((comm, &status), "held", 1000),
            hers,
            "{comm:?} {status:?}"
        );
    }
}

/// The bus and logind of the test's own, the test's user's session the
/// first, and a socket in `at` to be told on, which does not wait: what
/// the stand-in is handed in place of the machine's.
fn the_session_s_world(at: &Path) -> (Bus, Logind, UnixDatagram) {
    let bus = Bus::configured(
        "console-race",
        Configuration::system().owning(logind::NAME.word()),
    );
    let uid = atomos_syscall::process::getuid().as_raw();
    let logind = Logind::start(&bus, State::of(Session::graphical("1", uid)));
    let told = UnixDatagram::bind(at.join("notify")).expect("a socket to tell");
    told.set_nonblocking(true)
        .expect("a socket that does not wait");
    (bus, logind, told)
}

/// The stand-in of `way` and `console`, started on `bus` with the socket
/// `notify` to tell and `input` its standard input: its lines, each without
/// its mark, until it is done, and what it told the socket, read once it
/// was done.
fn stood_until_done(
    (way, console, input): (&str, &str, Stdio),
    bus: &Bus,
    (notify, told): (&Path, &UnixDatagram),
) -> (Vec<String>, String) {
    let notify = notify.to_str().expect("a path in UTF-8");
    let (stand_in, heard) = part_started_as(
        (&this_program(), "stand-in"),
        &[way, console],
        &[
            ("NOTIFY_SOCKET", notify),
            ("DBUS_SYSTEM_BUS_ADDRESS", bus.address()),
        ],
        input,
    );
    let pid = stand_in.id();
    let mark = format!("stand-in {way}: ");
    let until = Instant::now() + Timeout::Answer.duration();
    let mut stood = Vec::new();
    while !stood
        .last()
        .is_some_and(|step: &String| step.starts_with("done ("))
    {
        let line = said_lines::first_matching(&heard, |_| true, until)
            .unwrap_or_else(|| panic!("the stand-in was not done in time: {stood:?}"));
        let step = line
            .strip_prefix(&mark)
            .unwrap_or_else(|| panic!("a line not the stand-in's: {line}"));
        stood.push(step.to_owned());
    }
    ended_by_the_test(stand_in);
    assert!(
        stood[0].starts_with(&format!("runs in the compositor's place, pid {pid} (")),
        "{stood:?}"
    );
    let mut datagram = [0_u8; 64];
    let length = told.recv(&mut datagram).expect("told before it said so");
    (
        stood,
        String::from_utf8_lossy(&datagram[..length]).into_owned(),
    )
}

/// The stand-in's step `what` among `stood`.
fn stood_as<'a>(stood: &'a [String], what: &str) -> &'a str {
    stood
        .iter()
        .find(|line| line.starts_with(what))
        .map_or_else(|| panic!("no step {what:?}: {stood:?}"), String::as_str)
}

/// Verifies: the `release` stand-in says `READY=1` to the socket systemd
/// names, has logind take control, release it and take it again, and says
/// what its descriptors lead to. Technique: scenario. Oracle: observation,
/// the datagram told and logind's record of the calls.
fn a_stand_in_says_ready_and_releases_control_and_takes_it_again() {
    let at = atomos_testkit::shallow::directory("console-race").expect("a directory");
    let (bus, logind, told) = the_session_s_world(at.path());
    let (stood, ready) = stood_until_done(
        ("release", "/dev/tty1", Stdio::null()),
        &bus,
        (&at.path().join("notify"), &told),
    );
    assert_eq!(ready, "READY=1");
    stood_as(&stood, "said READY=1 (");
    // It started nothing: setpriv became it.
    stood_as(&stood, "found no (sd-pam) of its session (");
    stood_as(&stood, "TakeControl returned (");
    stood_as(&stood, "ReleaseControl returned (");
    stood_as(
        &stood,
        "holds no console among its descriptors: 0 /dev/null, ",
    );
    stood_as(&stood, "TakeControl again returned (");
    for line in &stood {
        assert!(line.contains(", tty_nr 0, at "), "{line}");
    }
    let members: Vec<String> = logind.calls().into_iter().map(|call| call.member).collect();
    assert_eq!(members, ["TakeControl", "ReleaseControl", "TakeControl"]);
}

/// Verifies: the `give-up` stand-in has logind take control, and says
/// each refusal: a console not there, and a standard input that is no
/// terminal to give up or to switch from. Technique: example. Oracle:
/// observation.
fn a_stand_in_giving_up_finds_no_console_and_no_terminal_to_give_up() {
    let at = atomos_testkit::shallow::directory("console-race").expect("a directory");
    let (bus, logind, told) = the_session_s_world(at.path());
    let console = at.path().join("tty1");
    let console = console.to_str().expect("a path in UTF-8");
    let (stood, ready) = stood_until_done(
        ("give-up", console, Stdio::null()),
        &bus,
        (&at.path().join("notify"), &told),
    );
    assert_eq!(ready, "READY=1");
    for step in [
        "TakeControl returned (".to_owned(),
        format!("cannot open {console}: No such file or directory (os error 2) ("),
        format!("TIOCNOTTY refused: {NO_CONSOLE} ("),
        format!("VT_ACTIVATE refused: {NO_CONSOLE} ("),
    ] {
        stood_as(&stood, &step);
    }
    let members: Vec<String> = logind.calls().into_iter().map(|call| call.member).collect();
    assert_eq!(members, ["TakeControl"]);
}

/// Verifies: the `release` stand-in that holds a console on a descriptor
/// says so, naming the descriptor and where it leads -- the step whose
/// "no console" the QEMU test reads would say otherwise. Technique:
/// example. Oracle: observation, the descriptor the test handed it.
fn a_stand_in_releasing_says_the_console_it_holds() {
    let at = atomos_testkit::shallow::directory("console-race").expect("a directory");
    let (bus, _logind, told) = the_session_s_world(at.path());
    let (_terminal, console) = a_console();
    let held = open(
        console.as_str(),
        OFlags::RDWR | OFlags::NOCTTY,
        Mode::empty(),
    )
    .expect("the console opened");
    let (stood, _ready) = stood_until_done(
        ("release", &console, Stdio::from(held)),
        &bus,
        (&at.path().join("notify"), &told),
    );
    stood_as(&stood, &format!("holds a console: 0 {console} ("));
}

/// Verifies: the `give-up` stand-in opens a console it finds without
/// `O_NOCTTY`, and says so. Technique: example. Oracle: observation.
fn a_stand_in_giving_up_opens_a_console_it_finds() {
    let at = atomos_testkit::shallow::directory("console-race").expect("a directory");
    let (bus, _logind, told) = the_session_s_world(at.path());
    let (_terminal, console) = a_console();
    let (stood, _ready) = stood_until_done(
        ("give-up", &console, Stdio::null()),
        &bus,
        (&at.path().join("notify"), &told),
    );
    stood_as(&stood, &format!("opened {console} without O_NOCTTY ("));
    stood_as(&stood, &format!("TIOCNOTTY refused: {NO_CONSOLE} ("));
}

/// The watchdog's time a watched stand-in is handed, in microseconds, as
/// systemd hands it (`WATCHDOG_USEC`): a word every tenth of a second.
const WATCHED_FOR: &str = "200000";

/// Verifies: a stand-in whose unit systemd watches says `WATCHDOG=1` once
/// it is done, again and again, as the compositor it stands for does, and
/// ends well at its unit's stop, `SIGTERM`. Technique: scenario. Oracle:
/// observation, the datagrams told and how it ended.
fn a_watched_stand_in_says_it_is_alive_until_its_stop() {
    let at = atomos_testkit::shallow::directory("console-race").expect("a directory");
    let (bus, _logind, told) = the_session_s_world(at.path());
    let notify = at.path().join("notify");
    let notify = notify.to_str().expect("a path in UTF-8");
    let (mut stand_in, heard) = part_started_as(
        (&this_program(), "stand-in"),
        &["give-up", "/dev/tty1"],
        &[
            ("NOTIFY_SOCKET", notify),
            ("DBUS_SYSTEM_BUS_ADDRESS", bus.address()),
            ("WATCHDOG_USEC", WATCHED_FOR),
        ],
        Stdio::null(),
    );
    heard_first(&heard, "stand-in give-up: done (");
    let words: Vec<String> = (0..3).map(|_| told_within_patience(&told)).collect();
    assert_eq!(words, ["READY=1", "WATCHDOG=1", "WATCHDOG=1"]);
    let pid = stand_in.id();
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Errno::SRCH)
        .and_then(|process| pidfd_open(process, PidfdFlags::empty()))
        .and_then(|process| pidfd_send_signal(process.as_fd(), Signal::TERM))
        .expect("its stop sent");
    assert_eq!(
        atomos_testkit::processes::ended_within(pid, PATIENCE),
        Ok(true),
        "the stand-in did not end at its stop"
    );
    let ended = stand_in.wait().expect("the stand-in waited for");
    assert!(ended.success(), "{ended}");
}

/// The next word told on `told`, a socket that does not wait, once it is
/// readable within [`PATIENCE`].
fn told_within_patience(told: &UnixDatagram) -> String {
    let ready = poll(
        &mut [PollFd::new(told, PollFlags::IN)],
        Some(&Timespec::from(PATIENCE)),
    )
    .expect("the socket waited for");
    assert_eq!(ready, 1, "nothing told within an answer's bound");
    let mut datagram = [0_u8; 64];
    let length = told.recv(&mut datagram).expect("what was told");
    String::from_utf8_lossy(&datagram[..length]).into_owned()
}

/// Verifies: a descriptor leads to a console where it leads to the console
/// asked, the system's console or a virtual console, and not to the
/// terminal of the process, a serial line, a pseudo-terminal not asked, or
/// anything else. Technique: partition. Oracle: specification, the
/// kernel's names of its consoles (devices.txt).
fn a_console_is_the_one_asked_the_system_s_or_a_virtual_one() {
    for (target, console, is) in [
        ("/dev/pts/7", "/dev/pts/7", true),
        ("/dev/console", "/dev/tty1", true),
        ("/dev/tty1", "/dev/tty1", true),
        ("/dev/tty63", "/dev/tty1", true),
        ("/dev/tty", "/dev/tty1", false),
        ("/dev/ttyS0", "/dev/tty1", false),
        ("/dev/tty1a", "/dev/tty1", false),
        ("/dev/pts/7", "/dev/tty1", false),
        ("/dev/null", "/dev/tty1", false),
        ("socket:[21344]", "/dev/tty1", false),
    ] {
        assert_eq!(is_a_console(target, console), is, "{target} as {console}");
    }
}

/// Verifies: a stand-in started where nobody waits to hear it is ready
/// says so and ends, asking logind nothing. Technique: error guessing.
/// Oracle: observation.
fn a_stand_in_with_nobody_to_tell_it_is_ready_says_so_and_ends() {
    // No socket named, and one named empty, which the sender sends nothing
    // to and calls sent.
    for socket in [None, Some("")] {
        let stand_in = Run::new(this_program())
            .env(PART, "stand-in")
            .args(["give-up", "/dev/tty1"]);
        let stand_in = match socket {
            None => stand_in.env_remove("NOTIFY_SOCKET"),
            Some(socket) => stand_in.env("NOTIFY_SOCKET", socket),
        };
        let out = stand_in
            .output()
            .unwrap_or_else(|error| panic!("the stand-in: {}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{socket:?}: {said}");
        assert!(
            said.lines().last().is_some_and(|line| line.starts_with(
                "stand-in give-up: no NOTIFY_SOCKET: the session's unit is of Type=notify ("
            )),
            "{socket:?}: {said}"
        );
    }
}

/// Verifies: a racer asked to end by a word no process's name can be --
/// empty, or longer than the 15 bytes the kernel keeps -- refuses before it
/// races. Technique: boundary value (0, 1, 15 and 16 bytes). Oracle:
/// specification, `proc_pid_comm(5)`.
fn a_racer_asked_to_end_no_process_s_name_is_refused() {
    for name in ["", &"n".repeat(NAME_LENGTH + 1)] {
        let (ended_well, said) = part_played_to_its_end("racer", &["/dev/tty1", "1", name]);
        assert!(!ended_well, "{name:?}: {said}");
        assert_eq!(
            said,
            format!("racer: {name:?} is no process's name: one of 1 to {NAME_LENGTH} bytes\n")
        );
    }
    // The longest and the shortest a name may be pass the check, and are
    // looked for: none is found.
    let (_terminal, console) = a_console();
    let (holding, heard) = part_started("holder", &[&console], &[]);
    heard_first(&heard, "holder: holds ");
    for name in ["n", &"n".repeat(NAME_LENGTH)] {
        let (ended_well, said) = part_played_to_its_end("racer", &[&console, "2", name]);
        assert!(!ended_well, "{name:?}: {said}");
        assert!(
            said.contains(&format!("racer: no {name} of its user's among ")),
            "{name:?}: {said}"
        );
    }
    ended_by_the_test(holding);
}

/// Verifies: a controlling terminal is given up once, and only by the
/// session it is the terminal of. Technique: state-transition -- in a
/// child that leads a session of its own, a pseudo-terminal opened without
/// `O_NOCTTY` becomes its controlling terminal; given up, it is none, and
/// asked again the kernel finds no terminal to give up. Oracle:
/// specification, `tty_ioctl(4)`'s `TIOCNOTTY` and `/proc/self/stat`'s
/// `tty_nr`. The child blocks `SIGHUP` first: the leader that gives its
/// terminal up sends it to the terminal's foreground group, its own. Not
/// the caller's terminal: no terminal of this process's, and a file no
/// terminal at all.
fn a_controlling_terminal_is_given_up_once_and_only_by_its_session() {
    let (_terminal, path) = a_console();
    // Started as the holder is, in the test's own group: the leader of a
    // group of its own could lead no session.
    let (mut part, heard) = part_started("given-up", &[&path], &[]);
    let said = heard_first(&heard, "given-up: ");
    let ended = part.wait().expect("the part waited for");
    assert!(ended.success(), "{said}");
    let (held, answers) = said
        .strip_prefix("given-up: held tty_nr ")
        .and_then(|rest| rest.split_once(';'))
        .unwrap_or_else(|| panic!("no terminal said: {said}"));
    assert!(
        held.parse::<u64>().is_ok_and(|number| number != 0),
        "{said}"
    );
    assert_eq!(
        answers,
        format!(" TIOCNOTTY accepted; then tty_nr 0; again TIOCNOTTY refused: {NO_CONSOLE}"),
    );
    let side = open(path.as_str(), OFlags::RDWR | OFlags::NOCTTY, Mode::empty())
        .expect("its terminal side opened");
    assert_eq!(asked_of(&side, Asked::GiveUp), Err(Errno::NOTTY));
    let file = std::fs::File::open(this_program()).expect("this program's file opened");
    assert_eq!(asked_of(&file, Asked::GiveUp), Err(Errno::NOTTY));
}

/// Verifies: a part or words the program does not know are refused, and
/// said. Technique: partition (a part of none, a way of none, too few
/// words). Oracle: specification, the module's list of parts.
fn a_part_the_program_does_not_play_is_refused() {
    for (part, words) in [
        ("compositor", &["/dev/tty1"][..]),
        ("stand-in", &["leave", "/dev/tty1"][..]),
        ("racer", &["/dev/tty1", "1"][..]),
    ] {
        let (ended_well, said) = part_played_to_its_end(part, words);
        assert!(!ended_well, "{part}: {said}");
        assert!(
            said.starts_with(&format!("console race: no part {part} with the words ")),
            "{said}"
        );
    }
}
