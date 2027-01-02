// SPDX-License-Identifier: Apache-2.0

//! Which way out the machine reaches the world by (Q-272, multi-WAN): the
//! interface the kernel routes a packet to an address of the world's
//! through, and whether the world answers there -- asked on the daemon's
//! line while one of several ways out fails and is back, which is how the
//! test sees the machine's traffic leave by the next and come back to the
//! first (docs/boot/testd.md, "Asked on its line").

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::Duration;

use atomos_netlink::route::{KernelLink, KernelRoute, Lookup};

/// How long the world is given to answer.
const PATIENCE: Duration = Duration::from_secs(2);

/// Say into `transcript` which way out `address` is reached by: `TESTD
/// way <address> <device>`, and why after a tab where the world's resolver
/// there did not answer by it.
pub(crate) fn tell(address: Ipv4Addr, transcript: &crate::transcript::Transcript) {
    // The world's resolver takes a connection on DNS's port: DNS over TCP
    // (RFC 7766), which it serves at every address it stands at, asked over
    // TLS or not.
    transcript.say(&line(
        address,
        &out(SocketAddrV4::new(address, atomos_dns::PORT)),
    ));
}

/// The line [`tell`] says of `address` and the way it was found to go.
fn line(address: Ipv4Addr, way: &Result<String, (String, String)>) -> String {
    match way {
        Ok(by) => format!("TESTD way {address} {by}"),
        Err((by, why)) => format!("TESTD way {address} {by}\t{why}"),
    }
}

/// The way out a packet to `at` leaves by, as the kernel's routing says
/// it, where what listens at `at` answered there; or that way -- `-` where
/// no route leads there -- and why not.
fn out(at: SocketAddrV4) -> Result<String, (String, String)> {
    let by = leaving_by(*at.ip()).map_err(|why| ("-".to_owned(), why))?;
    match answered(at, PATIENCE) {
        Ok(()) => Ok(by),
        Err(why) => Err((by, why)),
    }
}

/// The name of the link a packet to `address` leaves by, asked of the
/// kernel's rules and tables as the packet itself would be, by the one
/// lookup the `routed` claims ask ([`crate::routes::looked_up`]). The
/// kernel answers before its request returns: no bound of time stands
/// between the question and its answer, which a loaded machine could miss
/// and so say no route where one leads there.
fn leaving_by(address: Ipv4Addr) -> Result<String, String> {
    let routes = routes_to(address)?;
    let links = crate::sockets::machine::every_link();
    let links = links.map_err(|why| format!("the links of the route to {address}: {why}"))?;
    named(address, &routes, &links)
}

/// The route the kernel answers it would take to `address`; its refusal
/// where none leads there, said.
fn routes_to(address: Ipv4Addr) -> Result<Vec<KernelRoute>, String> {
    let lookup = Lookup {
        destination: IpAddr::V4(address),
        arriving: None,
        mark: None,
    };
    crate::routes::looked_up(&lookup)
        .map(|route| vec![route])
        .map_err(|why| format!("no route to {address}: {why}"))
}

/// The name of the link `routes`, the kernel's answer for `address`, leave
/// by, among `links`: the first route's, which is the one the kernel takes;
/// why not where it names none, or none of `links`.
fn named(
    address: Ipv4Addr,
    routes: &[KernelRoute],
    links: &[KernelLink],
) -> Result<String, String> {
    let index = routes
        .first()
        .and_then(|route| route.link)
        .ok_or_else(|| format!("no route to {address}: the kernel named no link"))?;
    links
        .iter()
        .find(|link| link.index == index)
        .map(|link| link.name.clone())
        .ok_or_else(|| format!("the route to {address} leaves by link {index}, which is gone"))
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

    use atomos_testkit::network_namespace::isolated;
    use atomos_testkit::timeout::Timeout;

    /// A world on the loopback that takes one connection, and where it is:
    /// what the connection said, read to its end, is what the thread gives
    /// back.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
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
    fn the_way_is_the_link_the_kernel_routes_by_and_none_where_no_route_leads() {
        // A network of the test's own: the loopback alone, and no route to
        // anything else.
        isolated(Timeout::Answer, || {
            let loopback = Ipv4Addr::LOCALHOST;
            assert_eq!(super::leaving_by(loopback), Ok("lo".to_owned()));
            let world = Ipv4Addr::new(192, 0, 2, 1);
            let unrouted = super::leaving_by(world);
            assert!(
                unrouted.as_ref().is_err_and(|why| {
                    why.starts_with("no route to 192.0.2.1: ") && why.contains("unreachable")
                }),
                "{unrouted:?}"
            );
            // Asked whether the world answers there: the way is none, and
            // why.
            assert_eq!(
                super::out(SocketAddrV4::new(world, atomos_dns::PORT)),
                Err(("-".to_owned(), unrouted.expect_err("no route")))
            );
            // The kernel's answer, read against links that are not the one
            // it names, and an answer that names none.
            let routes = super::routes_to(loopback).expect("the loopback's route");
            assert_eq!(
                super::named(loopback, &routes, &[]),
                Err(format!(
                    "the route to 127.0.0.1 leaves by link {}, which is gone",
                    routes[0].link.expect("a link")
                ))
            );
            let links = crate::sockets::machine::every_link().expect("the links");
            assert_eq!(
                super::named(loopback, &[], &links),
                Err("no route to 127.0.0.1: the kernel named no link".to_owned())
            );
        });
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
            SocketAddrV4::new(Ipv4Addr::BROADCAST, atomos_dns::PORT),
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
        let (answering, at) = world();
        assert_eq!(super::out(at), Ok("lo".to_owned()));
        answering.join().expect("the world");
        // Where nobody answers, the way is said, and why.
        let (_held, empty) = nobody();
        let Err((by, why)) = super::out(empty) else {
            panic!("an answer where nobody listens");
        };
        assert_eq!(by, "lo");
        assert!(why.contains("did not answer"), "{why}");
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
        super::tell(
            Ipv4Addr::new(192, 0, 2, 1),
            &crate::transcript::Transcript::default(),
        );
        // Of a world nothing here answers for: its way, and why not.
        let nowhere = Ipv4Addr::new(192, 0, 2, 1);
        let unanswered = super::line(
            nowhere,
            &super::out(std::net::SocketAddrV4::new(nowhere, atomos_dns::PORT)),
        );
        assert!(
            unanswered.starts_with("TESTD way 192.0.2.1 ") && unanswered.contains('\t'),
            "{unanswered}"
        );
    }
}
