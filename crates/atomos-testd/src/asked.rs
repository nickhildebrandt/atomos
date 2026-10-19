// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke.

use std::io::BufRead as _;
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
}

/// What `line` asks for, if anything: a word, and an id after it where the
/// word takes one.
pub(crate) fn command(line: &str) -> Option<Command> {
    let line = line.trim_end_matches('\r');
    match line.split_once(' ') {
        None => match line {
            "ask" => Some(Command::Round),
            "break" => Some(Command::Breaking),
            _ => None,
        },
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

/// Whether whoever runs the machine gave the daemon a line.
pub(crate) fn present() -> bool {
    std::fs::metadata(PORT).is_ok()
}

/// Hand every command read from the port to `handle`, for as long as the
/// machine runs; at once, where there is no port.
pub(crate) fn serve(mut handle: impl FnMut(Command)) {
    if !present() {
        return;
    }
    loop {
        // Read until the harness's end goes away, and again once it is back:
        // a port with nobody on the other end reads as ended.
        if let Ok(port) = std::fs::File::open(PORT) {
            for line in std::io::BufReader::new(port).lines() {
                let Ok(line) = line else {
                    break;
                };
                if let Some(asked) = command(&line) {
                    handle(asked);
                }
            }
        }
        std::thread::sleep(AGAIN);
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, command};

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
            "", "ASK", " ask", "asks", "break ", "mend", "ask a b", "mend\ta", "touch a",
        ] {
            assert_eq!(command(other), None, "{other:?}");
        }
    }
}
