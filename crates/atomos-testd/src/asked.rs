// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke. A start whose round is deferred reads it first,
//! until it asks that round: the machine's claims asked once another machine
//! that answers for some of them stands ([`deferred`]).

use std::io::BufRead;
use std::path::Path;

use crate::answer::failed;

/// The port the harness asks on: QEMU's `virtserialport` of this name, which
/// udev links here.
pub(crate) const PORT: &str = concat!(
    "/dev/virtio-ports/",
    atomos_namespace::reverse_domain!("testd")
);

/// What a line on the port asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `ask`: every claim answered again, a round of its own.
    Round,
    /// `break`: the breaking run, on a boot that asks for one.
    Breaking,
    /// `break <id>`: one claim broken.
    Break(String),
    /// `mend <id>`: one claim mended.
    Mend(String),
    /// `ask <id>`: one claim asked, once.
    Ask(String),
    /// `beyond <id>`: to the prober, a certificate's horizon asked one
    /// second past the last instant it lasts -- the breaking run's.
    Beyond(String),
    /// `reboot`: the machine started again, cleanly -- what a disturbance
    /// asks of it before a round (Q-187).
    Reboot,
    /// `alone`: the machine started again as [`Command::Reboot`] does, its
    /// next start marked as one whose cluster's other members are gone, so
    /// that it asks none of the cluster's claims (decision 0148, amended
    /// 2026-12-27; `crate::alone`).
    Alone,
    /// `state <unit>`: the unit's state as systemd says it, `ActiveState` --
    /// what the harness reads of k3s while its cluster's other members are
    /// gone, and once one is back.
    State(String),
    /// `ready <unit>`: the unit's start waited for, systemd's word that it
    /// started, as long as a claim that takes the voter waits -- what the
    /// harness waits for of k3s once a member of its cluster is back.
    Ready(String),
    /// `quorum`: whether the other voters of this server's etcd keep the
    /// cluster's quorum without it, waited for as long as a claim that takes
    /// the voter waits, and whole whatever a wait before it came to
    /// (decision 0148, amended 2026-12-26) -- what the disturbance that
    /// stops another member asks once it goes on.
    Quorum,
    /// `at <network> <address>`: the machine is at another address on that
    /// network from now on -- told the prober after a disturbance, as a
    /// session dialled again is handed the next address (Q-187).
    At(String, std::net::Ipv4Addr),
    /// `gone <service>`: what the prober serves of the world, taken away --
    /// a disturbance (Q-187).
    Gone(Service),
    /// `back <service>`: and given back.
    Back(Service),
    /// `full`: each place the machine writes to filled until a write is
    /// refused, held a moment, and emptied -- a disturbance (Q-265).
    Full,
    /// `air off`, `air on`: the access points the machine's own daemon
    /// stands for, taken off the air and put back -- a disturbance of a
    /// machine that joins a WLAN.
    Aired(bool),
    /// `way <address>`: which of the machine's ways out a packet to
    /// `address` leaves by, and whether the world answers there -- asked
    /// while one way out fails and is back (Q-272, multi-WAN).
    Way(std::net::Ipv4Addr),
    /// What the machine holds, read out.
    ReadOut(ReadOut),
    /// `coverage <unit>`, and after a tab each place of the project's files:
    /// the code coverage of a service of the machine's own of its scripts
    /// there, in a coverage run -- the service stopped, what its runtime
    /// wrote converted and answered (decision 0277 §9).
    Coverage(atomos_test_world::coverage::Ask),
    /// `woken <unit> <seconds>`: what the unit's processes were woken for
    /// over that span of the machine's own time -- asked of the health watch
    /// on an idle router (measurement 0373) -- which the daemon answers
    /// itself once the span is out.
    Woken(String, u64),
    /// A test's step's: [`Stepping`] answers it.
    Step(StepCommand),
}

/// What the machine holds that a line asks it to read out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOut {
    /// `tracked`: how many connections the kernel's table holds, and how
    /// many it may -- asked before and after the prober floods the machine
    /// (measurement 0097).
    Tracked,
    /// `memory`: what each part of the machine held at most -- each unit's
    /// peak, the ARC's counters, the kernel's account -- read once a test
    /// asked everything of it (decision 0099).
    Memory,
    /// `network`: what the network holds at a moment -- the connection
    /// table's counts, the firewall's ruleset with its counters and its
    /// sets' elements, the neighbours -- read as the prober says a claim it
    /// asked across the machine failed.
    Network,
}

/// What a line asks for among a test's steps (decision 0277 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StepCommand {
    /// `mark`: where the journal ends now, kept -- taken just before an act
    /// among a test's steps, so that a step's `journal` asked after it
    /// reads the lines logged since.
    Mark,
    /// `restart <unit>`: the unit restarted, as `systemctl restart` restarts
    /// it -- an act among a test's steps.
    Restart(String),
}

/// What the daemon keeps of a test's steps between the lines that ask them
/// (decision 0277 §3): where the journal ended at the last mark.
#[derive(Debug, Default)]
pub(crate) struct Stepping {
    marked: Option<String>,
}

impl Stepping {
    /// Where the journal ended at the last mark that found its end: what a
    /// step's `journal` asked after it reads from. None before the first.
    pub(crate) fn marked(&self) -> Option<&str> {
        self.marked.as_deref()
    }

    /// The line that answers `command`: the journal's end read by
    /// `journalctl` and kept, `TESTD marked` ([`atomos_test_world::said::Marked`]);
    /// the unit restarted by `restart`, `TESTD restarted <unit>`
    /// ([`atomos_test_world::said::Reply`]) -- each with why not after a tab,
    /// where it was not. A mark that could not be read keeps the one before.
    pub(crate) fn answered(
        &mut self,
        command: StepCommand,
        journalctl: &str,
        restart: &dyn Fn(&str) -> Result<(), String>,
    ) -> String {
        match command {
            StepCommand::Mark => {
                let came = crate::journal::cursor(journalctl, crate::answer::PATIENCE)
                    .map(|cursor| self.marked = Some(cursor));
                atomos_test_world::said::Marked::new(came).written()
            }
            StepCommand::Restart(unit) => {
                let came = restart(&unit);
                atomos_test_world::said::Reply::new(
                    atomos_test_world::said::Act::Restarted,
                    &unit,
                    came,
                )
                .written()
            }
        }
    }
}

/// What of the world the prober serves that a disturbance takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    /// `dhcp`: the servers that hand the machine its address where it joins
    /// a network by DHCP.
    Dhcp,
    /// `dns`: the world's resolvers, and the one each such network names.
    Dns,
}

impl Service {
    /// Its word on the line.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Dns => "dns",
        }
    }
}

/// What the daemon prints for `asked` where its answer is one call that
/// needs nothing of the round -- what the machine holds, read out from
/// `from` (its network and its parts, as `crate::read_out` reads them), a
/// service's code coverage -- each line ended. Nothing for every command
/// the daemon answers itself -- a round, a claim broken, mended or asked,
/// the machine rebooted, its cluster's quorum asked, filled or taken off
/// the air, a way out asked -- or the prober's alone.
pub(crate) fn answered(
    asked: &Command,
    from: (
        &crate::network_state::Network<'_>,
        &crate::memory::Machine<'_>,
    ),
) -> String {
    match asked {
        Command::ReadOut(readout) => format!("{}\n", crate::read_out(*readout, from)),
        // At the end of a coverage run: the service stopped, and what its
        // runtime wrote answered (decision 0277 §9), a line of the answer
        // each.
        Command::Coverage(ask) => format!("{}\n", crate::coverage::answer(ask)),
        Command::Round
        | Command::Breaking
        | Command::Break(_)
        | Command::Mend(_)
        | Command::Ask(_)
        | Command::Beyond(_)
        | Command::Reboot
        | Command::Alone
        | Command::State(_)
        | Command::Ready(_)
        | Command::Quorum
        | Command::At(..)
        | Command::Gone(_)
        | Command::Back(_)
        | Command::Full
        | Command::Aired(_)
        | Command::Way(_)
        | Command::Woken(..)
        | Command::Step(_) => String::new(),
    }
}

/// What `line` asks for, if anything: a word, and an id after it where the
/// word takes one.
pub(crate) fn command(line: &str) -> Option<Command> {
    let line = line.trim_end_matches('\r');
    match line.split_once(' ') {
        None => match line {
            "ask" => Some(Command::Round),
            "break" => Some(Command::Breaking),
            "reboot" => Some(Command::Reboot),
            atomos_test_world::answer::ALONE => Some(Command::Alone),
            "quorum" => Some(Command::Quorum),
            "full" => Some(Command::Full),
            "tracked" => Some(Command::ReadOut(ReadOut::Tracked)),
            "memory" => Some(Command::ReadOut(ReadOut::Memory)),
            "network" => Some(Command::ReadOut(ReadOut::Network)),
            "mark" => Some(Command::Step(StepCommand::Mark)),
            _ => None,
        },
        Some(("way", address)) => Some(Command::Way(address.parse().ok()?)),
        Some(("woken", rest)) => {
            let (unit, seconds) = rest.split_once(' ')?;
            if !crate::woken::named(unit) {
                return None;
            }
            Some(Command::Woken(
                unit.to_owned(),
                crate::woken::span(seconds)?,
            ))
        }
        Some(("at", rest)) => {
            let (network, address) = rest.split_once(' ')?;
            if network.is_empty() || network.contains(char::is_whitespace) {
                return None;
            }
            Some(Command::At(network.to_owned(), address.parse().ok()?))
        }
        Some(("air", "off")) => Some(Command::Aired(false)),
        Some(("air", "on")) => Some(Command::Aired(true)),
        Some((word @ ("gone" | "back"), service)) => {
            let service = match service {
                "dhcp" => Service::Dhcp,
                "dns" => Service::Dns,
                _ => return None,
            };
            Some(if word == "gone" {
                Command::Gone(service)
            } else {
                Command::Back(service)
            })
        }
        Some((atomos_test_world::coverage::WORD, _)) => {
            atomos_test_world::coverage::read_ask(line).map(Command::Coverage)
        }
        Some((word, id)) if !id.is_empty() && !id.contains(char::is_whitespace) => {
            let id = id.to_owned();
            match word {
                "break" => Some(Command::Break(id)),
                "mend" => Some(Command::Mend(id)),
                "ask" => Some(Command::Ask(id)),
                "beyond" => Some(Command::Beyond(id)),
                "restart" => Some(Command::Step(StepCommand::Restart(id))),
                atomos_test_world::answer::STATE => Some(Command::State(id)),
                atomos_test_world::answer::READY => Some(Command::Ready(id)),
                _ => None,
            }
        }
        Some(_) => None,
    }
}

/// Whether whoever runs the machine gave the daemon a line.
pub(crate) fn present() -> bool {
    there(Path::new(PORT))
}

/// Whether there is a file at `path`, as the kernel finds it.
fn there(path: &Path) -> bool {
    std::fs::metadata(path).is_ok()
}

/// The daemon's end of its line: the port, read a whole line at a time.
///
/// The port is opened once and kept open: closing the guest's end throws
/// away what arrived in it meanwhile, and a harness that connects while it
/// is closed again would lose its first line -- a breaking run waiting for
/// an answer to a line nobody read. A start whose round is deferred
/// ([`deferred`]) opens it before its round and hands it on to [`serve`].
pub(crate) struct Line<R> {
    /// The port, or a test's stand-in for it.
    port: R,
    /// What was read of a line not yet ended.
    begun: String,
}

impl<R: BufRead> Line<R> {
    /// A line read from `port`.
    pub(crate) const fn over(port: R) -> Self {
        Self {
            port,
            begun: String::new(),
        }
    }

    /// The next whole line, without its end, once it has come -- a line
    /// begun kept across a read that found the port ended, as a port with
    /// nobody on the other end reads, or failed, after which `again` says
    /// whether to read again: none once it says not to. Bytes that are no
    /// text are no command, and are passed over. The daemon's own wait for
    /// its harness's end ([`Returns::again`]) says so only where the wait
    /// itself failed, so on a machine a line is read for as long as the
    /// machine runs; a test's port is given up.
    pub(crate) fn next(&mut self, again: impl Fn() -> bool) -> Option<String> {
        loop {
            match self.port.read_line(&mut self.begun) {
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    self.begun.clear();
                }
                Ok(0) | Err(_) => {
                    if !again() {
                        return None;
                    }
                }
                Ok(_) if self.begun.ends_with('\n') => {
                    let line = self.begun.trim_end_matches('\n').to_owned();
                    self.begun.clear();
                    return Some(line);
                }
                Ok(_) => {}
            }
        }
    }
}

/// The daemon's port as the start hands it on to [`serve`].
pub(crate) enum Port {
    /// Not opened yet: [`serve`] opens it.
    Unopened,
    /// Whoever runs the machine gave the daemon no line.
    Absent,
    /// Opened, once: its line, and the word of its harness's end coming
    /// back.
    Opened(Line<std::io::BufReader<std::fs::File>>, Returns),
    /// It could not be opened, or stopped being served: why, said in the
    /// journal.
    Failed(String),
}

/// The port of the line ([`PORT`]) opened ([`opened_at`]).
pub(crate) fn opened() -> Port {
    opened_at(Path::new(PORT))
}

/// The port at `port` opened, and told of its harness's end coming back
/// from now on ([`Returns`]); absent where whoever runs the machine gave
/// the daemon no line. An open refused is not tried again: in the image
/// the daemon is the port's one opener and the port is there, so what
/// `virtio_console`'s `port_fops_open` refuses -- a port another opener
/// holds (`EBUSY`), or one the host has not set up (`ENXIO`) -- is a fault
/// to say, not to wait out.
fn opened_at(port: &Path) -> Port {
    if !there(port) {
        return Port::Absent;
    }
    let why = match std::fs::File::open(port) {
        Ok(opened) => match Returns::of(&opened) {
            Ok(returns) => {
                return Port::Opened(Line::over(std::io::BufReader::new(opened)), returns);
            }
            Err(error) => failed("the harness's end coming back cannot be told")(error),
        },
        Err(error) => failed("it was not opened")(error),
    };
    Port::Failed(said(format!("{}: {why}", port.display())))
}

/// `why` said in the journal, at the priority of an error: the daemon ends
/// failed for it.
fn said(why: String) -> String {
    crate::say(atomos_journal::Priority::Error, &why);
    why
}

/// Whether the start's round was deferred until the line asked it
/// (docs/boot/testd.md, "Asked on its line"), and the line it was asked
/// on, to be served on: where `told` -- the test handed the machine under
/// test the credential `atomos.deferred`, and its line, opened only then,
/// is `line` -- the daemon says `TESTD deferred until asked` and reads it
/// until `ask`, saying of each other line before it that it is not done,
/// then `TESTD round 1`, which begins the start's round as `TESTD round 2`
/// begins the next. Told with no line, it says that the round is made at
/// once. Each line is said by `say`; `again` says whether to read again
/// after a read that found the port ended ([`Line::next`]). A line given up
/// before `ask` makes the round at once as well, and says so -- which on a
/// machine only a failed wait for the harness's end does
/// ([`Returns::again`]): the deferral waits for `ask` as long as the
/// machine runs.
pub(crate) fn deferred<R: BufRead>(
    told: bool,
    line: Option<Line<R>>,
    again: impl Fn() -> bool,
    say: &dyn Fn(&str),
) -> (bool, Option<Line<R>>) {
    if !told {
        return (false, line);
    }
    let Some(mut line) = line else {
        say("TESTD deferred\tno line to be asked on: the round is made at once");
        return (false, None);
    };
    say("TESTD deferred until asked");
    loop {
        let Some(read) = line.next(&again) else {
            say("TESTD deferred\tthe line ended before it asked: the round is made at once");
            return (false, None);
        };
        if command(&read) == Some(Command::Round) {
            break;
        }
        say(&format!(
            "TESTD deferred\t{read:?} not done: the start's round is asked first"
        ));
    }
    say("TESTD round 1");
    (true, Some(line))
}

/// [`deferred`] on the daemon's port: its line read until `ask` where
/// `told`, read again each time its harness's end comes back; the port
/// handed on as it was, or failed where the wait for that end failed.
pub(crate) fn deferred_on(told: bool, port: Port, say: &dyn Fn(&str)) -> (bool, Port) {
    match port {
        Port::Opened(line, returns) => {
            let (asked, line) = deferred(told, Some(line), || returns.again(), say);
            let port = match line {
                Some(line) => Port::Opened(line, returns),
                None => Port::Failed(returns.ended()),
            };
            (asked, port)
        }
        port => {
            let none = None::<Line<std::io::BufReader<std::fs::File>>>;
            (deferred(told, none, || false, say).0, port)
        }
    }
}

/// Hand every command read from `port` -- opened here, where it is not yet
/// ([`opened`]) -- to `handle`, for as long as the machine runs, read again
/// each time its harness's end comes back ([`Returns`]); at once, where
/// there is no port.
///
/// # Errors
///
/// Why the port could not be opened, or stopped being served: said in the
/// journal, and the daemon ends failed.
pub(crate) fn serve(port: Port, handle: impl FnMut(Command)) -> Result<(), String> {
    let port = match port {
        Port::Unopened => opened(),
        port => port,
    };
    match port {
        Port::Unopened | Port::Absent => Ok(()),
        Port::Failed(why) => Err(why),
        Port::Opened(line, returns) => {
            hand_on(Some(line), || returns.again(), handle);
            Err(returns.ended())
        }
    }
}

/// Hand every command read from `line` to `handle`, for as long as it is
/// read ([`Line::next`], `again` after a read of a port found ended); at
/// once, where there is none.
fn hand_on<R: BufRead>(
    line: Option<Line<R>>,
    again: impl Fn() -> bool,
    mut handle: impl FnMut(Command),
) {
    let Some(mut line) = line else {
        return;
    };
    while let Some(read) = line.next(&again) {
        if let Some(asked) = command(&read) {
            handle(asked);
        }
    }
}

/// The harness's end of a port coming back, as `virtio_console` tells it:
/// `SIGIO` to the port's owner, set `O_ASYNC`, each time the host opens or
/// closes its end or sends something (`drivers/char/virtio_console.c`,
/// `handle_control_message`'s `VIRTIO_CONSOLE_PORT_OPEN` and `in_intr`,
/// both through `send_sigio_to_port`) -- the one word of it: `poll(2)` says
/// a port the host has not opened is ready, hung up, all the while. The
/// signal is sent to the thread that serves the port alone, which blocks it
/// and reads it from a signalfd: no other thread of the daemon's is
/// touched, and `SIGIO`, which ends a process that neither blocks nor
/// handles it, never reaches one that does neither.
pub(crate) struct Returns {
    /// The serving thread's `SIGIO`, read from a signalfd.
    signals: std::os::fd::OwnedFd,
    /// Why the last wait failed, where one did.
    failure: std::cell::Cell<Option<atomos_syscall_process::Errno>>,
}

impl Returns {
    /// Told of `port`'s readiness from now on, on the calling thread: set
    /// before the first read, so that a return between a read and the
    /// wait is told to the wait.
    fn of(port: &impl std::os::fd::AsFd) -> Result<Self, atomos_syscall_process::Errno> {
        use atomos_syscall::fs::{OFlags, fcntl_getfl, fcntl_setfl, fcntl_setown_thread};
        use atomos_syscall::signal::{
            Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd,
        };
        use atomos_syscall_process::process::Signal;

        let io = SignalSet::empty().with(Signal::IO)?;
        pthread_sigmask(Masking::Block, io)?;
        let signals = signalfd(io, SignalfdFlags::CLOEXEC | SignalfdFlags::NONBLOCK)?;
        fcntl_setown_thread(port, atomos_syscall::thread::gettid()?)?;
        fcntl_setfl(port, fcntl_getfl(port)? | OFlags::ASYNC)?;
        Ok(Self {
            signals,
            failure: std::cell::Cell::new(None),
        })
    }

    /// Waited for until the port is told ready again -- for as long as it
    /// takes: the daemon serves the port for as long as the machine runs
    /// --, and every word of it read away.
    fn awaited(&self) -> Result<(), atomos_syscall_process::Errno> {
        use atomos_syscall::event::{PollFd, PollFlags, poll_until};

        poll_until(&mut [PollFd::new(&self.signals, PollFlags::IN)], None)?;
        while atomos_syscall::signal::signalfd_read(&self.signals).is_ok() {}
        Ok(())
    }

    /// Whether to read the port again: once its harness's end is back
    /// ([`Self::awaited`]); never where the wait failed, why kept for
    /// [`Self::ended`].
    fn again(&self) -> bool {
        match self.awaited() {
            Ok(()) => true,
            Err(error) => {
                self.failure.set(Some(error));
                false
            }
        }
    }

    /// Why the port stopped being served, said in the journal: the wait
    /// for its harness's end failed.
    fn ended(&self) -> String {
        let why = self.failure.take().map_or_else(
            || "the line ended".to_owned(),
            failed("the harness's end coming back was not waited for"),
        );
        said(why)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Command, Line, ReadOut, Returns, Service, StepCommand, Stepping, command, deferred,
        deferred_on,
    };

    /// A port as the harness's end makes it: each read answers the next of
    /// what it was given -- bytes, nothing where the other end is gone, a
    /// failure -- and nothing once all is read.
    struct Port(std::collections::VecDeque<std::io::Result<&'static [u8]>>);

    impl std::io::Read for Port {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                Some(Ok(bytes)) => {
                    into[..bytes.len()].copy_from_slice(bytes);
                    Ok(bytes.len())
                }
                Some(Err(why)) => Err(why),
                None => Ok(0),
            }
        }
    }

    /// What a test's port says once it is found ended: give it up.
    const fn never() -> bool {
        false
    }

    /// A line over a port that answers `reads` one after another.
    fn line_over(reads: Vec<std::io::Result<&'static [u8]>>) -> Line<std::io::BufReader<Port>> {
        // Unbuffered beyond each read, so that every answer is a read.
        Line::over(std::io::BufReader::with_capacity(64, Port(reads.into())))
    }

    #[test]
    fn a_line_is_read_whole_across_ends_and_failures_of_the_port() {
        // Technique: state transitions of the reader -- a line begun, the
        // other end gone, a read failed, the line ended, the port given up
        // -- each with a pause counted. Oracle: the protocol, a line ended
        // by `\n`, with the part read before a pause kept; none once the
        // pause says not to read again.
        // A read of nothing after "as" ends that read with what it had; the
        // next read of nothing is the port found ended.
        let mut line = line_over(vec![
            Ok(b"as"),
            Ok(b""),
            Ok(b""),
            Err(std::io::Error::other("the port is reset")),
            Ok(b"k\nbreak networks:up/private\n"),
        ]);
        let paused = std::cell::Cell::new(0);
        let again = || {
            paused.set(paused.get() + 1);
            paused.get() < 3
        };
        assert_eq!(line.next(again).as_deref(), Some("ask"));
        assert_eq!(paused.get(), 2, "a pause for the end, one for the failure");
        assert_eq!(
            line.next(again).as_deref(),
            Some("break networks:up/private")
        );
        assert_eq!(paused.get(), 2, "a line already there is read at once");
        assert_eq!(line.next(again), None, "given up at the third pause");
        assert_eq!(paused.get(), 3);
    }

    #[test]
    fn a_port_is_read_again_after_its_end_as_the_harness_returns_a_line_begun_kept() {
        // State transitions of the port: a line read and handed on; bytes
        // that are no text passed over; read as ended -- nobody on the
        // other end -- and read again once the harness is back; a line
        // begun, then ended, then an error, the line finished after them
        // and handed on whole; ended for good where the wait for the
        // harness fails.
        let line = line_over(vec![
            Ok(b"ask\n"),
            Ok(b"\xff\n"),
            Ok(b""),
            Ok(b"break net"),
            Ok(b""),
            Err(std::io::ErrorKind::BrokenPipe.into()),
            Ok(b"work/up\n"),
        ]);
        let waits = std::cell::Cell::new(0);
        let mut handed = Vec::new();
        super::hand_on(
            Some(line),
            || {
                waits.set(waits.get() + 1);
                waits.get() < 4
            },
            |asked| handed.push(asked),
        );
        assert_eq!(
            handed,
            [Command::Round, Command::Break("network/up".to_owned())]
        );
        assert_eq!(waits.get(), 4);
    }

    /// Boundaries, oracle open(2): no port is nothing served and no
    /// failure; a port there whose open is refused -- a socket's file,
    /// which open(2) refuses with `ENXIO` as `virtio_console` refuses a port
    /// the host has not set up -- is said at once, and not opened again:
    /// neither the deferral nor the serving opens it.
    #[test]
    fn a_port_is_opened_once_and_a_refusal_is_said() {
        let scratch = atomos_testkit::shallow::directory("asked").expect("a directory");
        let absent = scratch.path().join("absent");
        assert!(matches!(super::opened_at(&absent), super::Port::Absent));
        let port = scratch.path().join("port");
        let _bound = std::os::unix::net::UnixListener::bind(&port).expect("bound");
        let refused = format!(
            "{}: it was not opened: No such device or address (os error 6)",
            port.display()
        );
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let (asked, failed) = deferred_on(true, super::opened_at(&port), &say);
        assert!(!asked);
        assert_eq!(
            said.take(),
            ["TESTD deferred\tno line to be asked on: the round is made at once"]
        );
        assert!(matches!(&failed, super::Port::Failed(why) if *why == refused));
        assert_eq!(
            super::serve(failed, |_| panic!("nothing read")),
            Err(refused)
        );
    }

    /// State transition of a deferral on an opened port: `ask` read from
    /// it, the port handed on opened with what came after; not told,
    /// nothing read and nothing said.
    #[test]
    fn a_deferral_on_the_port_hands_it_on_opened() {
        let scratch = atomos_testkit::shallow::directory("asked").expect("a directory");
        let port = scratch.path().join("port");
        std::fs::write(&port, "ask\nmend a\n").expect("the port written");
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let (asked, opened) = deferred_on(true, super::opened_at(&port), &say);
        assert!(asked);
        assert_eq!(said.take(), ["TESTD deferred until asked", "TESTD round 1"]);
        let super::Port::Opened(mut line, _returns) = opened else {
            panic!("the port handed on opened");
        };
        assert_eq!(line.next(never).as_deref(), Some("mend a"));
        let (asked, unopened) = deferred_on(false, super::Port::Unopened, &say);
        assert!(!asked && matches!(unopened, super::Port::Unopened));
        assert_eq!(said.take(), Vec::<String>::new());
    }

    #[test]
    fn a_port_is_opened_where_it_is_and_none_where_there_is_none() {
        // Technique: the two partitions of the port, there and not. Oracle:
        // what is written into the port is what the line reads; with no port
        // there is no line, and this host, which has not the machine's port,
        // has none.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-asked-")
            .tempdir()
            .expect("a temporary directory");
        let port = temporary.path().join("port");
        assert!(matches!(super::opened_at(&port), super::Port::Absent));
        assert!(!super::present() && matches!(super::opened(), super::Port::Absent));
        std::fs::write(&port, "ask\n").expect("the port written");
        let super::Port::Opened(mut line, _returns) = super::opened_at(&port) else {
            panic!("the port that is there");
        };
        assert_eq!(line.next(never).as_deref(), Some("ask"));
    }

    #[test]
    fn every_command_read_is_handed_on_and_nothing_else() {
        // Technique: a line of commands and of what is none, served until
        // the port is given up. Oracle: [`command`] -- each command handed
        // on in its order, a line that asks nothing passed over; no line,
        // nothing handed on, and this host has no port.
        let mut handed = Vec::new();
        let mut hand = |asked: Command| handed.push(asked);
        let read = Some(line_over(vec![Ok(
            b"ask\ntouch a\nbreak networks:up/private\n",
        )]));
        super::hand_on(read, never, &mut hand);
        super::hand_on(None::<Line<std::io::BufReader<Port>>>, never, &mut hand);
        assert_eq!(super::serve(super::Port::Unopened, &mut hand), Ok(()));
        assert_eq!(
            handed,
            [
                Command::Round,
                Command::Break("networks:up/private".to_owned())
            ]
        );
    }

    #[test]
    fn a_deferred_start_waits_for_ask_and_says_each_other_line_not_done() {
        // Technique: decision table of the deferral, told or not, with a
        // line or without, and a line that ends before it asks. Oracle:
        // docs/boot/testd.md, "Asked on its line": told with a line, `TESTD
        // deferred until asked`, each line before `ask` said not done, and
        // `TESTD round 1` once it came; told with none, or with one that
        // ended first, the round at once and why; not told, nothing said
        // and the line as it was given.
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let paused = std::cell::Cell::new(0);
        let again = || {
            paused.set(paused.get() + 1);
            true
        };
        let (asked, line) = deferred(
            true,
            Some(line_over(vec![
                Ok(b"mend a\n\n"),
                Ok(b""),
                Ok(b"ask\nask\n"),
            ])),
            again,
            &say,
        );
        assert!(asked);
        assert_eq!(paused.get(), 1, "a pause while the harness's end was gone");
        assert_eq!(
            said.take(),
            [
                "TESTD deferred until asked",
                "TESTD deferred\t\"mend a\" not done: the start's round is asked first",
                "TESTD deferred\t\"\" not done: the start's round is asked first",
                "TESTD round 1",
            ]
        );
        // The line goes on to be served, what came after `ask` still in it.
        let mut line = line.expect("the line it was asked on");
        assert_eq!(
            line.next(again).as_deref().and_then(command),
            Some(Command::Round)
        );

        let (asked, line) = deferred(true, None::<Line<std::io::BufReader<Port>>>, again, &say);
        assert!(!asked && line.is_none());
        assert_eq!(
            said.take(),
            ["TESTD deferred\tno line to be asked on: the round is made at once"]
        );

        let (asked, line) = deferred(true, Some(line_over(vec![Ok(b"mend a\n")])), never, &say);
        assert!(!asked && line.is_none());
        assert_eq!(
            said.take(),
            [
                "TESTD deferred until asked",
                "TESTD deferred\t\"mend a\" not done: the start's round is asked first",
                "TESTD deferred\tthe line ended before it asked: the round is made at once",
            ]
        );

        // Not told: nothing said, the line as it was given.
        let (asked, line) = deferred(false, Some(line_over(vec![Ok(b"ask\n")])), again, &say);
        assert!(!asked);
        assert_eq!(
            line.and_then(|mut line| line.next(again)).as_deref(),
            Some("ask")
        );
        assert_eq!(said.take(), Vec::<String>::new());
        assert_eq!(paused.get(), 1);
    }

    /// The lines the specification shows, read from it.
    fn documented() -> Vec<String> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| *line != "### Asked on its line")
            .skip_while(|line| *line != "```")
            .skip(1)
            .take_while(|line| *line != "```")
            .map(|line| line.replace("<TAB>", "\t"))
            .collect()
    }

    #[test]
    fn the_lines_the_specification_shows_are_read_as_what_it_says_they_ask() {
        assert_eq!(
            documented()
                .iter()
                .map(|line| command(line))
                .collect::<Vec<_>>(),
            [
                Some(Command::Round),
                Some(Command::Breaking),
                Some(Command::Break("networks:up/private".to_owned())),
                Some(Command::Mend("networks:up/private".to_owned())),
                Some(Command::Ask("ssh:reachable/private".to_owned())),
                Some(Command::Beyond("tests:the-clock-lasts-a-day".to_owned())),
                Some(Command::Reboot),
                Some(Command::Alone),
                Some(Command::Quorum),
                Some(Command::State("k3s.service".to_owned())),
                Some(Command::Ready("k3s.service".to_owned())),
                Some(Command::At(
                    "external".to_owned(),
                    std::net::Ipv4Addr::new(203, 0, 113, 3)
                )),
                Some(Command::Gone(Service::Dhcp)),
                Some(Command::Back(Service::Dhcp)),
                Some(Command::Gone(Service::Dns)),
                Some(Command::Back(Service::Dns)),
                Some(Command::Aired(false)),
                Some(Command::Aired(true)),
                Some(Command::Full),
                Some(Command::Way(std::net::Ipv4Addr::new(9, 9, 9, 9))),
                Some(Command::ReadOut(ReadOut::Tracked)),
                Some(Command::ReadOut(ReadOut::Memory)),
                Some(Command::ReadOut(ReadOut::Network)),
                Some(Command::Coverage(atomos_test_world::coverage::Ask {
                    unit: "greeter.service".to_owned(),
                    places: vec!["/srv/greeter".to_owned()],
                })),
                Some(Command::Woken("atomos-node-health.service".to_owned(), 600)),
                Some(Command::Step(StepCommand::Mark)),
                Some(Command::Step(StepCommand::Restart(
                    "readings.service".to_owned()
                ))),
            ]
        );
    }

    /// A count asked is read by its reader and said as its line: a unit
    /// with no control group as why it cannot be counted.
    #[test]
    fn a_count_asked_is_said_by_its_reader() {
        let unit = "atomos-no-such-unit.service";
        let woken = crate::woken::said(
            unit,
            crate::woken::measured(
                std::path::Path::new(crate::woken::UNITS),
                std::path::Path::new(crate::woken::PROCESSES),
                unit,
                1,
                crate::woken::paused,
            ),
        );
        assert!(
            woken.starts_with("TESTD woken failed\t")
                && woken.contains("atomos-no-such-unit.service/cgroup.threads"),
            "{woken}"
        );
    }

    #[test]
    fn the_read_outs_and_a_service_s_coverage_are_answered_by_one_call() {
        // Technique: partition of the commands, every line the
        // specification shows. Oracle: docs/boot/testd.md -- `tracked` is
        // answered with one line, the table's two counts or why the kernel
        // does not say them, and `memory` with its lines ended by `TESTD
        // memory done`, `network` with its lines ended by `TESTD network
        // done`; `coverage` of a service that never ran here, that none was
        // recorded; every other line is the daemon's own to answer, and
        // nothing is printed for it here. The machine read is one of no
        // files and of commands that print nothing, so that nothing of the
        // host is read.
        let absent = "/nonexistent/atomos-testd";
        let network = crate::network_state::Network {
            netfilter: absent,
            ruleset: &["printf", ""],
            neighbours: &["printf", ""],
        };
        let machine = crate::memory::Machine {
            showing: &["printf", ""],
            arcstats: absent,
            meminfo: absent,
            slabinfo: absent,
            root: absent,
            groups: absent,
        };
        for line in documented() {
            let asked = command(&line).expect("a command");
            let said = super::answered(&asked, (&network, &machine));
            match asked {
                Command::ReadOut(ReadOut::Tracked) => assert!(
                    said.starts_with("TESTD tracked ") && said.lines().count() == 1,
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Memory) => assert!(
                    said.starts_with("TESTD memory ") && said.ends_with("TESTD memory done\n"),
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Network) => assert!(
                    said.starts_with("TESTD network tracked failed\t")
                        && said.ends_with("TESTD network done\n"),
                    "{said:?}"
                ),
                Command::Coverage(ask) => assert!(
                    said.starts_with(&atomos_test_world::coverage::unrecorded(&ask.unit, ""))
                        && said.lines().count() == 1,
                    "{said:?}"
                ),
                _ => assert_eq!(said, "", "{line}"),
            }
            assert!(said.is_empty() || said.ends_with('\n'), "{said:?}");
        }
    }

    #[test]
    fn nothing_else_asks_for_anything() {
        assert_eq!(
            command("ask\r"),
            Some(Command::Round),
            "ended as a terminal ends it"
        );
        for other in [
            "",
            "ASK",
            " ask",
            "asks",
            "break ",
            "mend",
            "ask a b",
            "mend\ta",
            "touch a",
            "reboot now",
            "alone now",
            "state",
            "state a.service b.service",
            "ready",
            "ready a.service b.service",
            "tracked now",
            "coverage",
            "coverage a.service now",
            "coverage a.service\tsrv/greeter",
            "woken",
            "woken atomos-node-health.service",
            "woken atomos-node-health.service 0",
            "woken a/b 600",
            "woken .. 600",
            "woken atomos-node-health.service 600 now",
            "at external",
            "at external nowhere",
            "at  203.0.113.3",
            "at external 203.0.113.3 now",
            "gone",
            "gone ntp",
            "back dns now",
            "gone DHCP",
            "mark now",
            "restart",
            "restart ",
            "restart a b",
        ] {
            assert_eq!(command(other), None, "{other:?}");
        }
    }

    /// Requirement Q-187 (asked on its line, where whoever runs the machine
    /// has one): without a line -- a harness that gave the daemon none --
    /// nothing is asked, and the daemon goes on at once. Oracle:
    /// docs/boot/testd.md, "Asked on its line".
    #[test]
    fn without_a_line_nothing_is_asked_and_the_daemon_goes_on() {
        assert!(
            !super::present(),
            "no machine the tests run on has the daemon's line"
        );
        assert_eq!(
            super::serve(super::Port::Unopened, |command| panic!(
                "{command:?} asked on no line"
            )),
            Ok(())
        );
    }

    /// Requirement decision 0277 §3: state transition of the daemon's
    /// steps -- marked, a mark that could not be read keeping the one
    /// before, a unit restarted and one not. Oracle: the line format of
    /// docs/boot/testd.md.
    #[test]
    fn a_mark_keeps_the_journal_s_end_and_a_restart_says_whether_it_was_done() {
        let mut stepping = Stepping::default();
        assert_eq!(stepping.marked(), None);
        let never = |_: &str| -> Result<(), String> { panic!("nothing is restarted") };
        // Each mark syncs the journal first (`--sync`, the first and the
        // third run), then reads its end: a cursor the first time, none the
        // second.
        let (_directory, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "case $1 in --sync) ;; *) case $n in 2) echo '-- cursor: s=1;i=2' ;; *) echo 'no \
             cursor' ;; esac ;; esac",
        );
        assert_eq!(
            stepping.answered(StepCommand::Mark, &journalctl, &never),
            "TESTD marked"
        );
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
        let refused = stepping.answered(StepCommand::Mark, &journalctl, &never);
        assert!(refused.starts_with("TESTD marked\t"), "{refused}");
        assert!(refused.contains("said no cursor"), "{refused}");
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
        let restart = |unit: &str| -> Result<(), String> {
            if unit == "readings.service" {
                Ok(())
            } else {
                Err(format!("{unit} not loaded"))
            }
        };
        let none = "/nonexistent/journalctl";
        assert_eq!(
            stepping.answered(
                StepCommand::Restart("readings.service".to_owned()),
                none,
                &restart
            ),
            "TESTD restarted readings.service"
        );
        assert_eq!(
            stepping.answered(StepCommand::Restart("x.service".to_owned()), none, &restart),
            "TESTD restarted x.service\tx.service not loaded"
        );
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
    }

    /// State transition, oracle `fcntl(2)` and `signalfd(2)`: a wait for
    /// the port's return is woken by its readiness's `SIGIO`, sent to the
    /// serving thread alone -- the test's process, whose other threads
    /// neither block nor handle it, would end otherwise -- and every word
    /// of it is read away, so that the next wait waits for the next.
    #[test]
    fn a_return_is_told_by_sigio_to_the_serving_thread_alone() {
        use std::io::Write as _;

        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let (owned, told) = std::sync::mpsc::channel();
        let (woken, wakes) = std::sync::mpsc::channel();
        let serving = std::thread::spawn(move || {
            use std::io::Read as _;

            let returns = Returns::of(&reader).expect("told");
            owned.send(()).expect("said");
            let mut reader = reader;
            for _ in 0..2 {
                returns.awaited().expect("waited");
                assert_eq!(
                    atomos_syscall::signal::signalfd_read(&returns.signals).map(drop),
                    Err(atomos_syscall_process::Errno::AGAIN),
                    "every word of the return read away"
                );
                // Read as the server reads, so that each write finds the
                // pipe empty.
                reader.read_exact(&mut [0_u8]).expect("read");
                woken.send(()).expect("said");
            }
        });
        told.recv().expect("the port owned");
        let bound = atomos_testkit::timeout::Timeout::Answer.duration();
        for _ in 0..2 {
            writer.write_all(b"x").expect("written");
            wakes.recv_timeout(bound).expect("woken by the signal");
        }
        serving.join().expect("served");
        assert_eq!(
            wakes.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected),
            "woken twice, once by each"
        );
    }
}
