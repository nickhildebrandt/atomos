// SPDX-License-Identifier: Apache-2.0

//! Which way out the machine reaches the world by (Q-272, multi-WAN): the
//! interface the kernel routes a packet to an address of the world's
//! through, and whether the world answers there -- asked on the daemon's
//! line while one of several ways out fails and is back, which is how the
//! test sees the machine's traffic leave by the next and come back to the
//! first (docs/boot/testd.md, "Asked on its line").

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;

/// How long the world is given to answer.
const PATIENCE: Duration = Duration::from_secs(2);

/// What asks the kernel the route to an address, the address after it.
const ROUTE: &[&str] = &["ip", "-4", "-o", "route", "get"];

/// A question for the root's name servers, the smallest a resolver
/// answers: an id, recursion desired, one question -- the root, `NS`,
/// `IN`. What it answers is not read; that it answers is the question.
const QUESTION: [u8; 17] = [
    0x61, 0x74, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
    0x01,
];

/// Say which way out `address` is reached by, on the daemon's line: `TESTD
/// way <address> <device>`, and why after a tab where the world's resolver
/// there did not answer by it.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn tell(address: Ipv4Addr) {
    println!(
        "{}",
        line(address, &out(ROUTE, SocketAddrV4::new(address, 53)))
    );
}

/// The line [`tell`] says of `address` and the way it was found to go.
fn line(address: Ipv4Addr, way: &Result<String, (String, String)>) -> String {
    match way {
        Ok(by) => format!("TESTD way {address} {by}"),
        Err((by, why)) => format!("TESTD way {address} {by}\t{why}"),
    }
}

/// The way out a packet to `at` leaves by, as `route` and the address say,
/// where what listens at `at` answered there; or that way -- `-` where no
/// route leads there -- and why not.
fn out(route: &[&str], at: SocketAddrV4) -> Result<String, (String, String)> {
    let address = at.ip().to_string();
    let mut asked = route.to_vec();
    asked.push(&address);
    let said =
        crate::answer::output_within(&asked, PATIENCE).map_err(|why| ("-".to_owned(), why))?;
    let Some(by) = device(&said.printed).filter(|_| said.worked) else {
        return Err((
            "-".to_owned(),
            format!("no route to {address}: {}", said.said.trim()),
        ));
    };
    let by = by.to_owned();
    match answered(at, PATIENCE) {
        Ok(()) => Ok(by),
        Err(why) => Err((by, why)),
    }
}

/// The interface a route as `ip route get` says it leaves by: the word
/// after `dev`.
fn device(said: &str) -> Option<&str> {
    let mut words = said.split_whitespace();
    words.find(|word| *word == "dev")?;
    words.next()
}

/// Whether whatever listens at `at` answers [`QUESTION`] within
/// `patience`, from a port of its own: a socket connected to it, so that
/// only its answer is read.
fn answered(at: SocketAddrV4, patience: Duration) -> Result<(), String> {
    let failed = |error: std::io::Error| format!("{at}: {}", atomos_error::said(&error));
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(failed)?;
    socket.connect(at).map_err(failed)?;
    socket.send(&QUESTION).map_err(failed)?;
    let mut answer = [0u8; 512];
    // A signal to the daemon -- a child of its ending -- is no silence.
    Uninterrupted::new(&socket, patience)
        .received(|socket| socket.recv(&mut answer))
        .map(|_| ())
        .map_err(|error| {
            format!(
                "{at} did not answer within {patience:?}: {}",
                atomos_error::said(&error)
            )
        })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    /// A world on the loopback that answers one question, and where it is.
    fn world() -> (std::thread::JoinHandle<()>, SocketAddrV4) {
        let world = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            world.local_addr().expect("its address").port(),
        );
        let answering = std::thread::spawn(move || {
            let mut question = [0u8; 512];
            let (length, from) = world.recv_from(&mut question).expect("asked");
            assert_eq!(&question[..length], &super::QUESTION);
            world.send_to(&question[..length], from).expect("answered");
        });
        (answering, at)
    }

    #[test]
    fn the_way_is_the_word_after_dev() {
        assert_eq!(
            super::device(
                "9.9.9.9 via 198.51.100.1 dev fibre src 198.51.100.20 uid 0 \\    cache "
            ),
            Some("fibre")
        );
        assert_eq!(super::device("9.9.9.9 dev"), None);
        assert_eq!(
            super::device("RTNETLINK answers: Network is unreachable"),
            None
        );
    }

    #[test]
    fn the_world_answers_or_is_said_not_to() {
        let (answering, at) = world();
        assert_eq!(super::answered(at, Timeout::Answer.duration()), Ok(()));
        answering.join().expect("the world");
        // Nobody listens there any more: refused, or not answered in time.
        let silent = super::answered(at, super::PATIENCE);
        assert!(silent.is_err(), "{silent:?}");
        // No patience at all is none a socket can have; and a broadcast is
        // no address a socket that did not ask for one is let send to.
        let impatient = super::answered(at, Duration::ZERO);
        assert!(impatient.is_err(), "{impatient:?}");
        let everybody = super::answered(SocketAddrV4::new(Ipv4Addr::BROADCAST, 53), Duration::ZERO);
        assert!(
            everybody.is_err_and(|why| why.starts_with("255.255.255.255:53: ")),
            "a broadcast"
        );
    }

    #[test]
    fn the_way_to_the_world_on_the_loopback_is_the_loopback() {
        let (answering, at) = world();
        assert_eq!(super::out(super::ROUTE, at), Ok("lo".to_owned()));
        answering.join().expect("the world");
        // Asked again, nobody answers: the way is said, and why.
        let Err((by, why)) = super::out(super::ROUTE, at) else {
            panic!("an answer from a world that is gone");
        };
        assert_eq!(by, "lo");
        assert!(why.contains("did not answer"), "{why}");
    }

    #[test]
    fn a_way_the_kernel_does_not_say_is_none() {
        let at = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 53);
        // A route asked of something that says nothing, and fails.
        let Err((by, why)) = super::out(&["false"], at) else {
            panic!("a way where nothing was said");
        };
        assert_eq!(
            (by.as_str(), why.as_str()),
            ("-", "no route to 192.0.2.1: ")
        );
        // And of something that is not there to ask.
        let Err((by, _)) = super::out(&["/nonexistent/atomos-route"], at) else {
            panic!("a way where nothing could be asked");
        };
        assert_eq!(by, "-");
    }

    #[test]
    fn the_line_says_the_way_and_why_not() {
        let world = Ipv4Addr::new(9, 9, 9, 9);
        assert_eq!(
            super::line(world, &Ok("fibre".to_owned())),
            "TESTD way 9.9.9.9 fibre"
        );
        assert_eq!(
            super::line(world, &Err(("lte".to_owned(), "silent".to_owned()))),
            "TESTD way 9.9.9.9 lte\tsilent"
        );
        // Said on the daemon's line, of a world nothing here routes or answers
        // for in time.
        super::tell(Ipv4Addr::new(192, 0, 2, 1));
    }
}
