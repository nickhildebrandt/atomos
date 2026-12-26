// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke.

use std::io::BufRead;
use std::ops::ControlFlow;
use std::path::Path;
use std::time::Duration;

/// The port the harness asks on: QEMU's `virtserialport` of this name, which
/// udev links here.
pub(crate) const PORT: &str = "/dev/virtio-ports/org.atomos.testd";

/// How long to wait before reading again where the harness's end is not
/// there: nobody connected yet, or gone and coming back.
const AGAIN: Duration = Duration::from_millis(200);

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
                _ => None,
            }
        }
        Some(_) => None,
    }
}

/// Whether whoever runs the machine gave the daemon a line, at `port`.
pub(crate) fn present(port: &Path) -> bool {
    std::fs::metadata(port).is_ok()
}

/// Hand every command read from the port to `handle`, for as long as the
/// machine runs; at once, where there is no port.
///
/// The port is opened once and kept open: closing the guest's end throws
/// away what arrived in it meanwhile, and a harness that connects while it
/// is closed again would lose its first line -- a breaking run waiting for
/// an answer to a line nobody read.
pub(crate) fn serve(mut handle: impl FnMut(Command)) {
    serve_at(Path::new(PORT), |asked| {
        handle(asked);
        ControlFlow::Continue(())
    });
}

/// [`serve`], of the port at `port`, until `handle` says it is done.
fn serve_at(port: &Path, handle: impl FnMut(Command) -> ControlFlow<()>) {
    if !present(port) {
        return;
    }
    served(
        std::io::BufReader::new(opened(|| std::fs::File::open(port))),
        handle,
    );
}

/// What `open` opens, asked again until it does: the port's other end not
/// there yet, or gone and coming back.
fn opened<T>(mut open: impl FnMut() -> std::io::Result<T>) -> T {
    loop {
        if let Ok(port) = open() {
            return port;
        }
        std::thread::sleep(AGAIN);
    }
}

/// Every command read from `port` handed to `handle`, a line at a time,
/// until `handle` says it is done: a port with nobody on its other end
/// reads as ended, and is read again once the harness's end is back, a
/// line begun kept.
fn served(mut port: impl BufRead, mut handle: impl FnMut(Command) -> ControlFlow<()>) {
    let mut line = String::new();
    loop {
        match port.read_line(&mut line) {
            Ok(0) | Err(_) => std::thread::sleep(AGAIN),
            Ok(_) if line.ends_with('\n') => {
                if let Some(asked) = command(line.trim_end_matches('\n'))
                    && handle(asked).is_break()
                {
                    return;
                }
                line.clear();
            }
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Read;
    use std::ops::ControlFlow;

    use super::{Command, Service, command, opened, present, serve, serve_at, served};

    /// Technique: partition -- a machine without the daemon's port, as
    /// every machine is that QEMU gave no virtio port of that name. Oracle:
    /// specification -- `serve` returns at once, and nothing is handled.
    ///
    /// Where nobody runs the machine with a line to the daemon, the daemon
    /// is not kept waiting for one.
    #[test]
    fn without_its_port_the_daemon_serves_nothing_and_goes_on() {
        assert!(!present(std::path::Path::new(super::PORT)));
        let mut handled = 0;
        serve(|_| handled += 1);
        assert_eq!(handled, 0);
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

    /// Technique: partition. Oracle: relation.
    ///
    /// docs/boot/testd.md, "Asked on its line": `gone` and `back` name a service by its word.
    ///
    /// The cases: every service.
    ///
    /// Decided by: the line read back -- a word said is the service it names.
    #[test]
    fn a_service_s_word_is_read_back_as_that_service() {
        for service in [Service::Dhcp, Service::Dns] {
            assert_eq!(
                command(&format!("gone {}", service.word())),
                Some(Command::Gone(service))
            );
            assert_eq!(
                command(&format!("back {}", service.word())),
                Some(Command::Back(service))
            );
        }
        assert_eq!(Service::Dhcp.word(), "dhcp");
        assert_eq!(Service::Dns.word(), "dns");
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// The daemon is asked on its line only where it has one.
    ///
    /// The cases: a port that is there and one that is not.
    ///
    /// Decided by: the file system's word on the path.
    #[test]
    fn a_line_is_present_where_its_port_is() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-port-")
            .tempdir()
            .expect("a directory of the test's own");
        let port = temporary.path().join("org.atomos.testd");
        assert!(!present(&port));
        std::fs::write(&port, "").expect("written");
        assert!(present(&port));
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// The port is opened once its other end is there, however long that takes.
    ///
    /// The cases: refused, refused, opened.
    ///
    /// Decided by: the opening asked again until it opens, and not after.
    #[test]
    fn a_port_not_there_yet_is_opened_once_it_is() {
        let mut asked = 0;
        let port = opened(|| {
            asked += 1;
            if asked < 3 {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            } else {
                Ok("the port")
            }
        });
        assert_eq!((port, asked), ("the port", 3));
    }

    /// A port that hands its reader each read in turn: some bytes, nothing
    /// (its other end gone), or a failure.
    struct Scripted(VecDeque<Option<&'static str>>);

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                Some(Some(bytes)) => {
                    buffer[..bytes.len()].copy_from_slice(bytes.as_bytes());
                    Ok(bytes.len())
                }
                Some(None) => Err(std::io::Error::other("the harness's end is gone")),
                None => Ok(0),
            }
        }
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// docs/boot/testd.md, "Asked on its line": each whole line is a command, a line begun
    /// before the harness's end went is finished when it is back, and a line that asks nothing
    /// is passed over.
    ///
    /// The cases: a line, the end gone with nothing begun, a line begun, the end gone, the line
    /// finished, a line of nothing, the last.
    ///
    /// Decided by: the commands the specification's lines ask, in order.
    #[test]
    fn whole_lines_are_commands_and_a_line_begun_is_finished_after_a_gap() {
        let port = Scripted(VecDeque::from([
            Some("ask\n"),
            Some(""),
            Some("mend networks:up"),
            Some(""),
            None,
            Some("/private\n"),
            Some("touch a\n"),
            Some("break b\n"),
        ]));
        let mut handed = Vec::new();
        served(std::io::BufReader::new(port), |asked| {
            let last = asked == Command::Break("b".to_owned());
            handed.push(asked);
            if last {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        assert_eq!(
            handed,
            [
                Command::Round,
                Command::Mend("networks:up/private".to_owned()),
                Command::Break("b".to_owned()),
            ]
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, "Asked on its line": where there is no line nothing is asked and the
    /// daemon goes on at once; where there is one, what is asked on it is done.
    ///
    /// The cases: a port that is not there and one that holds two lines.
    ///
    /// Decided by: the commands the lines ask, and none where there is no port.
    #[test]
    fn a_port_is_served_where_it_is_and_nothing_is_asked_where_it_is_not() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-serve-")
            .tempdir()
            .expect("a directory of the test's own");
        let port = temporary.path().join("org.atomos.testd");
        serve_at(&port, |asked| {
            panic!("{asked:?} asked where there is no line")
        });
        std::fs::write(&port, "ask\nbreak b\n").expect("written");
        let mut handed = Vec::new();
        serve_at(&port, |asked| {
            handed.push(asked);
            if handed.len() == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        assert_eq!(handed, [Command::Round, Command::Break("b".to_owned())]);
    }
}
