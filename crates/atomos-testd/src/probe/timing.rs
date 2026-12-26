// SPDX-License-Identifier: Apache-2.0

//! How long a connection takes (Q-256): the middle of a handful, timed by this
//! daemon again inside the namespace it is asked from.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_port::{Port, Protocol};
use atomos_test_world::answer::Answer;

use super::{PATIENCE, Prober, as_argument, itself};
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
        let program = match itself().and_then(|path| as_argument(&path)) {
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
        let ran = output_within(&argv, PATIENCE).map(|ran| (ran.worked, ran.said));
        clock_answered(ran, should, (address, network))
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
        let program = match itself().and_then(|path| as_argument(&path)) {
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
        connections_answered(&ran.said, (port, address, network), within, should)
    }
}

/// What the machine's clock at `address` answers a time request from
/// `network` that `ran` -- whether `ask-time` worked, and what it said -- or
/// could not be asked, where it `should` answer or not.
fn clock_answered(
    ran: Result<(bool, String), String>,
    should: bool,
    (address, network): (Ipv4Addr, &str),
) -> Answer {
    match ran {
        Ok((worked, _)) if worked == should => Answer::Ok,
        Ok((_, said)) if should => Answer::Failed(said.trim().to_owned()),
        Ok(_) => Answer::Failed(format!(
            "the clock at {address} answers a time request from {network}"
        )),
        Err(why) => Answer::Failed(why),
    }
}

/// What the time `said` by `time-connections` -- the middle of its
/// connections to `port` at `address` from `network`, in microseconds --
/// answers where it `should` be `within` milliseconds or not.
fn connections_answered(
    said: &str,
    (port, address, network): (Port, Ipv4Addr, &str),
    within: u64,
    should: bool,
) -> Answer {
    let Ok(micros) = said.trim().parse::<u64>() else {
        return Answer::Failed(format!("no time was said: {:?}", said.trim()));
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
    use std::net::Ipv4Addr;
    use std::process::ExitCode;

    use atomos_port::Port;
    use atomos_test_world::answer::Answer;

    use super::{clock_answered, connections_answered, time_connections};
    use crate::probe::tests::standing;
    use crate::probe::{Address, Internet, Network, Prober, Side, Stand};

    /// The machine's address on `lan`, where the prober stands as its
    /// client.
    const MACHINE: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);

    /// A prober standing on `lan` as the machine's client, the machine's
    /// address there known: one a claim asked from `lan` of `lan` is
    /// approached on.
    fn on_the_lan() -> Prober {
        let mut prober = standing(vec![Side {
            network: Network {
                name: "lan".to_owned(),
                provider: true,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe0".to_owned(),
            stand: Stand::Client,
            named: None,
            another: None,
        }]);
        prober.targets.insert("lan".to_owned(), MACHINE);
        prober
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A `clocked` claim holds where the machine's clock answers a time request from the
    /// network exactly where the claim says it should (decision 0132).
    ///
    /// The cases: whether `ask-time` worked, whether it should, and an ask that could not be
    /// made.
    ///
    /// Decided by: the claim's meaning; a failure says what the client said, or that the clock
    /// answered where it should not.
    #[test]
    fn a_time_request_is_judged_by_whether_the_clock_answered_as_it_should() {
        let at = (MACHINE, "lan");
        assert_eq!(
            clock_answered(Ok((true, String::new())), true, at),
            Answer::Ok
        );
        assert_eq!(
            clock_answered(Ok((false, String::new())), false, at),
            Answer::Ok
        );
        assert_eq!(
            clock_answered(
                Ok((false, "no answer from 10.1.0.1\n".to_owned())),
                true,
                at
            ),
            Answer::Failed("no answer from 10.1.0.1".to_owned())
        );
        assert_eq!(
            clock_answered(Ok((true, String::new())), false, at),
            Answer::Failed("the clock at 10.1.0.1 answers a time request from lan".to_owned())
        );
        assert_eq!(
            clock_answered(Err("ip ended".to_owned()), true, at),
            Answer::Failed("ip ended".to_owned())
        );
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A `latency` claim holds where the middle of the connections is made within the claim's
    /// milliseconds, or, where it should not be, is not (Q-256).
    ///
    /// The cases: on the bound (just under, at, just over 5 ms) each way the claim may say, and
    /// a time that is none.
    ///
    /// Decided by: the claim's meaning; the failure names the time to the microsecond and the
    /// bound.
    #[test]
    fn a_connection_time_is_judged_against_its_bound_in_whole_milliseconds() {
        let at = (Port::tcp(443), MACHINE, "lan");
        assert_eq!(connections_answered("4999\n", at, 5, true), Answer::Ok);
        assert_eq!(connections_answered("5000", at, 5, true), Answer::Ok);
        assert_eq!(
            connections_answered("5001", at, 5, true),
            Answer::Failed(
                "tcp/443 at 10.1.0.1 from lan answers in 5.001 ms, over 5 ms".to_owned()
            )
        );
        assert_eq!(connections_answered("5001", at, 5, false), Answer::Ok);
        assert_eq!(
            connections_answered("5000", at, 5, false),
            Answer::Failed(
                "tcp/443 at 10.1.0.1 from lan answers in 5.000 ms, within 5 ms".to_owned()
            )
        );
        assert_eq!(
            connections_answered(" refused\n", at, 5, true),
            Answer::Failed("no time was said: \"refused\"".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A connection's time is a TCP connection's (Q-256).
    ///
    /// The cases: a UDP port on a network the prober approaches.
    ///
    /// Decided by: not asked, and why, before anything is run.
    #[test]
    fn a_latency_is_not_asked_of_a_port_that_is_no_tcp_port() {
        assert_eq!(
            on_the_lan().waited(("lan", "lan"), Port::udp(53), 5, true),
            Answer::Failed("not asked: udp/53 is no TCP port".to_owned())
        );
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// `time-connections` says the middle time and ends well where its connections are made,
    /// and says why and ends badly where one is not (Q-256).
    ///
    /// The cases: a port a server the test holds listens on, and port 0, to which no connection
    /// is made.
    ///
    /// Decided by: the program's exit status.
    #[test]
    fn time_connections_ends_well_where_connections_are_made_and_badly_where_not() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let asked = |port: u16| time_connections(&["127.0.0.1".to_owned(), port.to_string()]);
        assert_eq!(asked(port), ExitCode::SUCCESS);
        assert_eq!(asked(0), ExitCode::FAILURE);
        drop(listener);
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
