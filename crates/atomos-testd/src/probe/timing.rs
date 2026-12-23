// SPDX-License-Identifier: Apache-2.0

//! How long a connection takes (Q-256): the middle of a handful, timed by this
//! daemon again inside the namespace it is asked from.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_port::{Port, Protocol};
use atomos_test_world::answer::Answer;

use super::{PATIENCE, Prober, itself};
use crate::answer::output_within;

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
        port: Port,
        within: u64,
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        if port.protocol != Protocol::Tcp {
            return unasked(format!("{} is no TCP port", port.written()));
        }
        let number = port.number.to_string();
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
            &number,
        ];
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => return Answer::Failed(ran.said.trim().to_owned()),
            Err(why) => return Answer::Failed(why),
        };
        let Ok(micros) = ran.said.trim().parse::<u64>() else {
            return Answer::Failed(format!("no time was said: {:?}", ran.said.trim()));
        };
        let asked = format!(
            "{} at {address} from {network} answers in {}.{:03} ms",
            port.written(),
            micros / 1000,
            micros % 1000
        );
        match (should, micros <= within * 1000) {
            (true, true) | (false, false) => Answer::Ok,
            (true, false) => Answer::Failed(format!("{asked}, over {within} ms")),
            (false, true) => Answer::Failed(format!("{asked}, within {within} ms")),
        }
    }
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

    #[test]
    fn time_connections_refuses_what_is_no_address_and_port() {
        // Partition of the arguments: too few, too many, and two that are
        // no address and port; oracle: the program's failure, before any
        // connection is made.
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        for refused in [
            words(&[]),
            words(&["127.0.0.1"]),
            words(&["127.0.0.1", "22", "33"]),
            words(&["nowhere", "22"]),
            words(&["127.0.0.1", "ssh"]),
        ] {
            assert_eq!(
                super::time_connections(&refused),
                std::process::ExitCode::FAILURE,
                "{refused:?}"
            );
        }
    }
}
