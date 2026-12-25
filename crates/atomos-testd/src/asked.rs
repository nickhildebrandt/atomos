// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke.

use std::io::BufRead as _;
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
    /// `tracked`: how many connections the kernel's table holds, and how
    /// many it may -- asked before and after the prober floods the machine
    /// (measurement 0097).
    Tracked,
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

/// What `line` asks for, if anything: a word, and an id after it where the
/// word takes one.
pub(crate) fn command(line: &str) -> Option<Command> {
    let line = line.trim_end_matches('\r');
    match line.split_once(' ') {
        None => match line {
            "ask" => Some(Command::Round),
            "break" => Some(Command::Breaking),
            "reboot" => Some(Command::Reboot),
            "full" => Some(Command::Full),
            "tracked" => Some(Command::Tracked),
            _ => None,
        },
        Some(("way", address)) => Some(Command::Way(address.parse().ok()?)),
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
        Some((word, id)) if !id.is_empty() && !id.contains(char::is_whitespace) => {
            let id = id.to_owned();
            match word {
                "break" => Some(Command::Break(id)),
                "mend" => Some(Command::Mend(id)),
                "ask" => Some(Command::Ask(id)),
                "beyond" => Some(Command::Beyond(id)),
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

/// Hand every command read from the port to `handle`, for as long as the
/// machine runs; at once, where there is no port ([`serve_at`]).
///
/// # Errors
///
/// Why the port could not be opened, or stopped being served.
pub(crate) fn serve(handle: impl FnMut(Command)) -> Result<(), String> {
    serve_at(Path::new(PORT), handle)
}

/// [`serve`], the port at `port`.
///
/// The port is opened once and kept open: closing the guest's end throws
/// away what arrived in it meanwhile, and a harness that connects while it
/// is closed again would lose its first line -- a breaking run waiting for
/// an answer to a line nobody read. A port whose other end is gone reads
/// as ended, and is read again once the harness's end is back
/// ([`Returns`]). An open refused is not tried again: in the image the
/// daemon is the port's one opener and the port is there, so what
/// `virtio_console`'s `port_fops_open` refuses -- a port another opener
/// holds (`EBUSY`), or one the host has not set up (`ENXIO`) -- is a fault
/// to say, not to wait out.
///
/// # Errors
///
/// Why the port could not be opened, or stopped being served: said in the
/// journal too, and the daemon ends failed.
fn serve_at(port: &Path, handle: impl FnMut(Command)) -> Result<(), String> {
    if !there(port) {
        return Ok(());
    }
    let why = match std::fs::File::open(port) {
        Ok(opened) => match Returns::of(&opened) {
            Ok(returns) => served(opened, || returns.awaited(), handle),
            Err(error) => failed("the harness's end coming back cannot be told")(error),
        },
        Err(error) => failed("it was not opened")(error),
    };
    let why = format!("{}: {why}", port.display());
    crate::say(atomos_journal::Priority::Error, &why);
    Err(why)
}

/// Every command read from `port` handed to `handle`: where it reads as
/// ended -- nobody on the other end --, read again once `returned` says the
/// harness's end is back, a line begun kept. Why it stopped: `returned`
/// failed.
fn served(
    port: impl std::io::Read,
    mut returned: impl FnMut() -> Result<(), atomos_syscall_process::Errno>,
    mut handle: impl FnMut(Command),
) -> String {
    let mut port = std::io::BufReader::new(port);
    let mut line = String::new();
    loop {
        match port.read_line(&mut line) {
            // Bytes that are no text are no command: passed over.
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => line.clear(),
            Ok(0) | Err(_) => {
                if let Err(error) = returned() {
                    return failed("the harness's end coming back was not waited for")(error);
                }
            }
            Ok(_) if line.ends_with('\n') => {
                if let Some(asked) = command(line.trim_end_matches('\n')) {
                    handle(asked);
                }
                line.clear();
            }
            Ok(_) => {}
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
struct Returns {
    signals: std::os::fd::OwnedFd,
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
        Ok(Self { signals })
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
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::{Command, Returns, Service, command, serve_at, served};

    /// A port as a test scripts it: each read the next of its reads, and
    /// the end of it once they are done.
    struct Scripted(VecDeque<std::io::Result<&'static [u8]>>);

    impl std::io::Read for Scripted {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            let bytes = self.0.pop_front().unwrap_or(Ok(b""))?;
            into[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    /// Boundaries, oracle open(2): no port is nothing served and no
    /// failure; a port there whose open is refused -- a socket's file,
    /// which open(2) refuses with `ENXIO` as `virtio_console` refuses a port
    /// the host has not set up -- is said at once, and not opened again.
    #[test]
    fn a_port_is_opened_once_and_a_refusal_is_said() {
        let scratch = atomos_testkit::shallow::directory("asked").expect("a directory");
        let absent = scratch.path().join("absent");
        assert_eq!(serve_at(&absent, |_| panic!("nothing read")), Ok(()));
        let port = scratch.path().join("port");
        let _bound = std::os::unix::net::UnixListener::bind(&port).expect("bound");
        assert_eq!(
            serve_at(&port, |_| panic!("nothing read")),
            Err(format!(
                "{}: it was not opened: No such device or address (os error 6)",
                port.display()
            ))
        );
    }

    #[test]
    fn a_port_is_read_again_after_its_end_as_the_harness_returns_a_line_begun_kept() {
        // State transitions of the port: a line read and handed on; bytes
        // that are no text passed over; read as ended -- nobody on the
        // other end -- and read again once the harness is back; a line
        // begun, then ended, then an error, the line finished after them
        // and handed on whole; ended for good where the wait for the
        // harness fails, which is said.
        let port = Scripted(VecDeque::from([
            Ok(&b"ask\n"[..]),
            Ok(&b"\xff\n"[..]),
            Ok(&b""[..]),
            Ok(&b"break net"[..]),
            Ok(&b""[..]),
            Err(std::io::ErrorKind::BrokenPipe.into()),
            Ok(&b"work/up\n"[..]),
        ]));
        let mut waits = 0;
        let mut handed = Vec::new();
        let why = served(
            port,
            || {
                waits += 1;
                if waits < 4 {
                    Ok(())
                } else {
                    Err(atomos_syscall_process::Errno::BADF)
                }
            },
            |asked| handed.push(asked),
        );
        assert_eq!(
            handed,
            [Command::Round, Command::Break("network/up".to_owned())]
        );
        assert_eq!(waits, 4);
        assert_eq!(
            why,
            format!(
                "the harness's end coming back was not waited for: {}",
                atomos_error::said(&atomos_syscall_process::Errno::BADF)
            )
        );
    }

    /// The lines the specification shows, read from it.
    fn documented() -> Vec<&'static str> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| *line != "### Asked on its line")
            .skip_while(|line| *line != "```")
            .skip(1)
            .take_while(|line| *line != "```")
            .collect()
    }

    #[test]
    fn the_lines_the_specification_shows_are_read_as_what_it_says_they_ask() {
        assert_eq!(
            documented().into_iter().map(command).collect::<Vec<_>>(),
            [
                Some(Command::Round),
                Some(Command::Breaking),
                Some(Command::Break("networks:up/private".to_owned())),
                Some(Command::Mend("networks:up/private".to_owned())),
                Some(Command::Ask("ssh:reachable/private".to_owned())),
                Some(Command::Beyond("tests:the-clock-lasts-a-day".to_owned())),
                Some(Command::Reboot),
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
                Some(Command::Tracked),
            ]
        );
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
            "tracked now",
            "at external",
            "at external nowhere",
            "at  203.0.113.3",
            "at external 203.0.113.3 now",
            "gone",
            "gone ntp",
            "back dns now",
            "gone DHCP",
        ] {
            assert_eq!(command(other), None, "{other:?}");
        }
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
