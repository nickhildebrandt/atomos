// SPDX-License-Identifier: Apache-2.0

//! How long a connection takes (Q-256): the middle of a handful, timed by this
//! daemon again inside the namespace it is asked from.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::{PATIENCE, Prober, itself};
use crate::answer::{Answer, output_within};

impl Prober {
    /// Whether the machine's clock, at its address on `on`, answers a time
    /// request sent from `network` -- this daemon asking it, in the
    /// network's namespace -- and whether it should.
    pub(super) fn timed(&self, network: &str, on: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let program = match itself() {
            Ok(program) => program,
            Err(why) => return Answer::Failed(why),
        };
        let at = address.to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "ask-time",
            &at,
        ];
        match output_within(&argv, PATIENCE) {
            Ok(ran) if ran.worked == should => Answer::Ok,
            Ok(ran) if should => Answer::Failed(ran.said.trim().to_owned()),
            Ok(_) => Answer::Failed(format!(
                "the clock at {address} answers a time request from {network}"
            )),
            Err(why) => Answer::Failed(why),
        }
    }

    /// Whether a connection to `port` at the machine's address on `on`,
    /// made from `network`, is made `within` milliseconds -- the middle of
    /// five -- and whether it should be (Q-256): timed as this daemon again
    /// inside the namespace. One that is not made at all is neither.
    pub(super) fn waited(
        &self,
        (network, on): (&str, &str),
        port: &str,
        within: &str,
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let (Some(number), Ok(within)) = (port.strip_prefix("tcp/"), within.parse::<u64>()) else {
            return unasked(format!("{port} within {within}ms is no TCP port and time"));
        };
        let program = match itself() {
            Ok(program) => program,
            Err(why) => return Answer::Failed(why),
        };
        let at = address.to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "time-connections",
            &at,
            number,
        ];
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => return Answer::Failed(ran.said.trim().to_owned()),
            Err(why) => return Answer::Failed(why),
        };
        let Ok(micros) = ran.said.trim().parse::<u64>() else {
            return Answer::Failed(format!("no time was said: {:?}", ran.said.trim()));
        };
        judged(
            &format!("{port} at {address} from {network}"),
            micros,
            (within, should),
        )
    }
}

/// The answer to whether `what` -- a port, where, from where -- answers
/// `within` milliseconds, as it `should` or should not, its connection
/// made in `micros` microseconds, the middle of five (Q-256). The median
/// found is said whether the claim holds or not: what a bound is measured
/// against is worth seeing either way.
fn judged(what: &str, micros: u64, (within, should): (u64, bool)) -> Answer {
    let found = format!("{}.{:03} ms", micros / 1000, micros % 1000);
    let asked = format!("{what} answers in {found}");
    let inside = micros <= within * 1000;
    let (expected, why) = if should {
        (
            format!("within {within} ms"),
            format!("{asked}, over {within} ms"),
        )
    } else {
        (
            format!("over {within} ms"),
            format!("{asked}, within {within} ms"),
        )
    };
    let holds = should == inside;
    Answer::compared(holds, if holds { asked } else { why }, expected, found)
}

/// How many connections a time is the middle of (Q-256): an odd number,
/// so that one is.
const TIMED: usize = 5;

/// How long one connection may take before it is none: past anything a
/// bound of a test's is.
const CONNECTED_WITHIN: Duration = Duration::from_secs(2);

/// `time-connections <address> <port>`: how long a TCP connection to the
/// address takes, in microseconds, the middle of [`TIMED`] -- said on a line
/// of its own -- or, where one is not made, why.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn time_connections(arguments: &[String]) -> std::process::ExitCode {
    let [address, port] = arguments else {
        eprintln!("time-connections: <address> <port>");
        return std::process::ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("time-connections: {address}:{port} is no address and port");
        return std::process::ExitCode::FAILURE;
    };
    match middle_of(std::net::SocketAddrV4::new(address, port)) {
        Ok(micros) => {
            println!("{micros}");
            std::process::ExitCode::SUCCESS
        }
        Err(why) => {
            println!("{why}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The middle of [`TIMED`] connections to `at`, in microseconds -- each
/// closed before the next -- or why one was not made.
fn middle_of(at: std::net::SocketAddrV4) -> Result<u128, String> {
    let mut times = Vec::with_capacity(TIMED);
    for _ in 0..TIMED {
        let started = std::time::Instant::now();
        let connected = std::net::TcpStream::connect_timeout(&at.into(), CONNECTED_WITHIN)
            .map_err(|error| {
                format!(
                    "no connection is made to {at}: {}",
                    atomos_error::said(&error)
                )
            })?;
        times.push(started.elapsed().as_micros());
        drop(connected);
    }
    times.sort_unstable();
    Ok(times[TIMED / 2])
}

#[cfg(test)]
mod tests {
    use crate::answer::Answer;

    #[test]
    fn a_time_is_judged_against_its_bound_either_way_with_both_values() {
        // Technique: boundary values around the bound, each way the claim
        // may be meant (Q-256). Oracle: docs/boot/testd.md's latency row --
        // held within it, and both values said either way.
        let what = "tcp/22 at 10.0.0.1 from lan";
        let at = |micros, within, should| super::judged(what, micros, (within, should));
        assert_eq!(
            at(2_000, 2, true),
            Answer::compared(
                true,
                format!("{what} answers in 2.000 ms"),
                "within 2 ms".to_owned(),
                "2.000 ms".to_owned()
            )
        );
        assert_eq!(
            at(2_001, 2, true),
            Answer::compared(
                false,
                format!("{what} answers in 2.001 ms, over 2 ms"),
                "within 2 ms".to_owned(),
                "2.001 ms".to_owned()
            )
        );
        assert_eq!(
            at(2_001, 2, false),
            Answer::compared(
                true,
                format!("{what} answers in 2.001 ms"),
                "over 2 ms".to_owned(),
                "2.001 ms".to_owned()
            )
        );
        assert_eq!(
            at(150, 2, false),
            Answer::compared(
                false,
                format!("{what} answers in 0.150 ms, within 2 ms"),
                "over 2 ms".to_owned(),
                "0.150 ms".to_owned()
            )
        );
    }

    #[test]
    fn a_connection_is_timed_as_the_middle_of_five_and_none_is_said() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let std::net::SocketAddr::V4(at) = listener.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        let micros = super::middle_of(at).expect("connections are made");
        assert!(micros < 1_000_000, "{micros} microseconds on the loopback");
        // Port 0, which no connection is made to: a port freed here is one
        // another test may take at once.
        let nowhere = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0);
        let why = super::middle_of(nowhere).expect_err("nothing listens");
        assert!(
            why.starts_with("no connection is made to 127.0.0.1:0: "),
            "{why}"
        );
        drop(listener);
    }
}
