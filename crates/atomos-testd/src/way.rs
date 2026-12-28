// SPDX-License-Identifier: Apache-2.0

//! Which way out the machine reaches the world by (Q-272, multi-WAN): the
//! interface the kernel routes a packet to an address of the world's
//! through, and whether the world answers there -- asked on the daemon's
//! line while one of several ways out fails and is back, which is how the
//! test sees the machine's traffic leave by the next and come back to the
//! first (docs/boot/testd.md, "Asked on its line").

use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::Duration;

/// How long the world is given to answer.
const PATIENCE: Duration = Duration::from_secs(2);

/// What asks the kernel the route to an address, the address after it.
const ROUTE: &[&str] = &["ip", "-4", "-o", "route", "get"];

/// The port the world's resolver takes a connection on: DNS over TCP (RFC
/// 7766), which it serves at every address it stands at, asked over TLS or
/// not.
const RESOLVER: u16 = 53;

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
        line(
            address,
            &out(ROUTE, PATIENCE, SocketAddrV4::new(address, RESOLVER))
        )
    );
}

/// The line [`tell`] says of `address` and the way it was found to go.
fn line(address: Ipv4Addr, way: &Result<String, (String, String)>) -> String {
    match way {
        Ok(by) => format!("TESTD way {address} {by}"),
        Err((by, why)) => format!("TESTD way {address} {by}\t{why}"),
    }
}

/// The way out a packet to `at` leaves by, as `route` and the address say
/// within `asked`, where what listens at `at` answered there; or that way
/// -- `-` where no route leads there, or none was said within `asked` --
/// and why not. The daemon asks within the world's [`PATIENCE`], and is
/// asked again where it said none (`atomos test`'s failing over); a test
/// asks within the bound of a program it starts.
fn out(route: &[&str], asked: Duration, at: SocketAddrV4) -> Result<String, (String, String)> {
    let address = at.ip().to_string();
    let mut argv = route.to_vec();
    argv.push(&address);
    let said = crate::answer::output_within(&argv, asked)
        .map_err(|why| ("-".to_owned(), String::from(why)))?;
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

/// Whether whatever listens at `at` answers within `patience`: a TCP
/// handshake, which the world answers by the way out the kernel routes it,
/// and nothing said in it -- so that asking which way the machine goes out
/// puts no byte of a question on the wire, in the clear or otherwise
/// (`traffic:encrypted`). A signal to the daemon -- a child of its ending --
/// is no silence: the handshake is waited out whole.
fn answered(at: SocketAddrV4, patience: Duration) -> Result<(), String> {
    TcpStream::connect_timeout(&at.into(), patience)
        .map(drop)
        .map_err(|error| {
            format!(
                "{at} did not answer within {patience:?}: {}",
                atomos_error::said(&error)
            )
        })
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    /// A world on the loopback that takes one connection, and where it is:
    /// what the connection said, read to its end, is what the thread gives
    /// back.
    fn world() -> (std::thread::JoinHandle<Vec<u8>>, SocketAddrV4) {
        let world = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            world.local_addr().expect("its address").port(),
        );
        let answering = std::thread::spawn(move || {
            let (mut asked, _) = world.accept().expect("asked");
            let mut said = Vec::new();
            asked.read_to_end(&mut said).expect("read to its end");
            said
        });
        (answering, at)
    }

    /// A port of the loopback nobody listens on, and what keeps it so: a
    /// socket bound there that never listens, for a port let go is the next
    /// one another test's listener may be given. Held for as long as the
    /// port is asked.
    fn nobody() -> (std::os::fd::OwnedFd, SocketAddrV4) {
        use atomos_syscall::net::{AddressFamily, SocketType};
        let held = atomos_syscall::net::socket(AddressFamily::INET, SocketType::STREAM, None)
            .expect("a socket");
        atomos_syscall::net::bind(&held, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("a port");
        let at =
            SocketAddrV4::try_from(atomos_syscall::net::getsockname(&held).expect("its address"))
                .expect("an IPv4 address");
        (held, at)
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
    fn the_world_answers_a_handshake_in_which_nothing_is_said() {
        // The world answers, and is said nothing: no byte of a question
        // crosses the wire.
        let (answering, at) = world();
        assert_eq!(super::answered(at, Timeout::Answer.duration()), Ok(()));
        assert_eq!(answering.join().expect("the world"), Vec::<u8>::new());
        // Where nobody listens it is refused, and said so.
        let (_held, empty) = nobody();
        let silent = super::answered(empty, super::PATIENCE);
        assert!(
            silent
                .as_ref()
                .is_err_and(|why| why.starts_with(&format!("{empty} did not answer within 2s: "))),
            "{silent:?}"
        );
        // No patience at all is none a handshake can have; and a broadcast
        // is no address a connection is made to.
        let impatient = super::answered(at, Duration::ZERO);
        assert!(impatient.is_err(), "{impatient:?}");
        let everybody = super::answered(
            SocketAddrV4::new(Ipv4Addr::BROADCAST, super::RESOLVER),
            super::PATIENCE,
        );
        assert!(
            everybody
                .as_ref()
                .is_err_and(|why| why.starts_with("255.255.255.255:53 did not answer within 2s: ")),
            "{everybody:?}"
        );
    }

    #[test]
    fn the_way_to_the_world_on_the_loopback_is_the_loopback() {
        // The kernel's route is asked of `ip`, a program started: given
        // the bound of one, never the world's two seconds, which a machine
        // at work passed before `ip` was given a processor (2026-12-25, at
        // a load of 190).
        let started = Timeout::Start.duration();
        let (answering, at) = world();
        assert_eq!(super::out(super::ROUTE, started, at), Ok("lo".to_owned()));
        answering.join().expect("the world");
        // Where nobody answers, the way is said, and why.
        let (_held, empty) = nobody();
        let Err((by, why)) = super::out(super::ROUTE, started, empty) else {
            panic!("an answer where nobody listens");
        };
        assert_eq!(by, "lo");
        assert!(why.contains("did not answer"), "{why}");
    }

    #[test]
    fn a_way_the_kernel_does_not_say_is_none() {
        let at = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 53);
        let started = Timeout::Start.duration();
        // A route asked of something that says nothing, and fails.
        let Err((by, why)) = super::out(&["false"], started, at) else {
            panic!("a way where nothing was said");
        };
        assert_eq!(
            (by.as_str(), why.as_str()),
            ("-", "no route to 192.0.2.1: ")
        );
        // And of something that is not there to ask.
        let Err((by, _)) = super::out(&["/nonexistent/atomos-route"], started, at) else {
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
