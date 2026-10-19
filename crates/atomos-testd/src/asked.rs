// SPDX-License-Identifier: Apache-2.0

//! Asked again (docs/boot/testd.md, "Asked again"): where whoever runs the
//! machine has a line to the daemon -- a port of QEMU's virtio console -- each
//! `ask` on it is a round of its own, every claim answered again as the first
//! time. What it is for is the machine after something was done to it: a
//! cable pulled and put back, a disk taken away, a restart.

use std::io::BufRead as _;
use std::time::Duration;

/// The port the harness asks on: QEMU's `virtserialport` of this name, which
/// udev links here.
pub(crate) const PORT: &str = "/dev/virtio-ports/org.atomos.testd";

/// What asks for a round.
const ASK: &str = "ask";

/// How long to wait before reading again where the harness's end is not
/// there: nobody connected yet, or gone and coming back.
const AGAIN: Duration = Duration::from_millis(200);

/// Answer every `ask` read from the port with `round`, numbered from two --
/// the boot's was the first -- for as long as the machine runs; at once,
/// where there is no port.
pub(crate) fn serve(mut round: impl FnMut(u32)) {
    if std::fs::metadata(PORT).is_err() {
        return;
    }
    let mut number = 1;
    loop {
        // Read until the harness's end goes away, and again once it is back:
        // a port with nobody on the other end reads as ended.
        if let Ok(port) = std::fs::File::open(PORT) {
            for line in std::io::BufReader::new(port).lines() {
                let Ok(line) = line else {
                    break;
                };
                if asks(&line) {
                    number += 1;
                    round(number);
                }
            }
        }
        std::thread::sleep(AGAIN);
    }
}

/// Whether `line` asks for a round: `ask`, and nothing else.
fn asks(line: &str) -> bool {
    line.trim_end_matches('\r') == ASK
}

#[cfg(test)]
mod tests {
    use super::asks;

    /// The line the specification shows, read from it.
    fn documented() -> &'static str {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| *line != "### Asked again")
            .find(|line| line.starts_with("> "))
            .and_then(|line| line.strip_prefix("> "))
            .expect("the specification shows what asks")
    }

    #[test]
    fn the_line_the_specification_shows_asks_and_nothing_else_does() {
        assert!(asks(documented()));
        assert!(asks("ask\r"), "a line ended as a terminal ends it");
        for other in ["", "ask again", " ask", "ASK", "asks"] {
            assert!(!asks(other), "{other:?}");
        }
    }
}
