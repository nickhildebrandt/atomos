// SPDX-License-Identifier: Apache-2.0

//! The machine's resolver told what a breaker asks of it, over its control
//! socket, by atomos's own client (decision 0313) -- no image carries
//! Debian's `unbound-control`:
//!
//! - `view-local-zone <view> <zone> <type>`: the zone a local zone of the
//!   type in the view, which answers the view's clients before the server
//!   does -- a name a network's view answers made one that does not exist
//!   (the neighbours' claims);
//! - `view-local-zone-remove <view> <zone>`: the zone taken out of the view
//!   again;
//!
//! and what the claim that nothing leaves in the clear asks of it
//! (`dns:nothing_in_the_clear`):
//!
//! - `flush-infra all` or `flush-infra <address>`: what it learnt of the
//!   servers it asks forgotten, of every one or of the one at the address,
//!   so that the resolvers it found out of reach are asked again at once;
//! - `list-auth-zones`: the authority zones it holds, a name a line, each
//!   written as one argument of a shell's -- every byte of a label that is
//!   no letter, digit, `-` or `_` as `\DDD`, as `dig` reads it -- with its
//!   final dot.
//!
//! Each told done only where Unbound said `ok`: a view it has not, which
//! its own client calls done, fails the breaker here.

use std::path::Path;
use std::time::Duration;

use atomos_unbound_control::command::{Command, InView, LocalZoneType, Servers, View};
use atomos_unbound_control::reply::Reply;

/// How long the resolver is given to answer: it sets a zone in memory.
const WITHIN: Duration = Duration::from_secs(10);

/// The verb `verb` with its arguments `rest`, told the resolver on
/// `socket`, what it lists written to `out`.
///
/// # Errors
///
/// A verb that is none of the resolver's, or as the verb's own.
pub(crate) fn verb(
    verb: &str,
    rest: &[String],
    socket: &Path,
    out: &mut impl std::io::Write,
) -> Result<(), String> {
    match verb {
        "view-local-zone" => view_local_zone(rest, socket),
        "view-local-zone-remove" => view_local_zone_remove(rest, socket),
        "flush-infra" => flush_infra(rest, socket),
        "list-auth-zones" => list_auth_zones(rest, socket, out),
        _ => Err(format!("{verb:?} is no verb of the resolver's")),
    }
}

/// `view-local-zone <view> <zone> <type>`, told the resolver on `socket`.
///
/// # Errors
///
/// Arguments it does not read, or the resolver not told or refusing, and
/// why.
pub(crate) fn view_local_zone(rest: &[String], socket: &Path) -> Result<(), String> {
    let [view, zone, kind] = rest else {
        return Err("usage: view-local-zone <view> <zone> <type>".to_owned());
    };
    let kind = LocalZoneType::ALL
        .into_iter()
        .find(|known| known.word() == kind)
        .ok_or_else(|| format!("{kind:?} is no type of a local zone atomos sets"))?;
    told(socket, &Command::ViewLocalZone(in_view(view, zone)?, kind))
}

/// `view-local-zone-remove <view> <zone>`, told the resolver on `socket`.
///
/// # Errors
///
/// As [`view_local_zone`].
pub(crate) fn view_local_zone_remove(rest: &[String], socket: &Path) -> Result<(), String> {
    let [view, zone] = rest else {
        return Err("usage: view-local-zone-remove <view> <zone>".to_owned());
    };
    told(socket, &Command::ViewLocalZoneRemove(in_view(view, zone)?))
}

/// `flush-infra all` or `flush-infra <address>`, told the resolver on
/// `socket`.
///
/// # Errors
///
/// An argument that is neither `all` nor an address, or the resolver not
/// told or refusing, and why.
pub(crate) fn flush_infra(rest: &[String], socket: &Path) -> Result<(), String> {
    let [servers] = rest else {
        return Err("usage: flush-infra all|<address>".to_owned());
    };
    let servers = if servers == "all" {
        Servers::All
    } else {
        Servers::At(
            servers
                .parse()
                .map_err(|_| format!("{servers:?} is neither all nor an address"))?,
        )
    };
    told(socket, &Command::FlushInfra(servers))
}

/// `list-auth-zones`: the authority zones of the resolver on `socket`, a
/// name a line, each its one argument with its final dot, written to `out`.
///
/// # Errors
///
/// An argument, the resolver not asked or refusing, a list that does not
/// read, or `out` not written, and why.
pub(crate) fn list_auth_zones(
    rest: &[String],
    socket: &Path,
    out: &mut impl std::io::Write,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err("usage: list-auth-zones".to_owned());
    }
    let said = match atomos_unbound_control::tell(socket, &Command::ListAuthZones, WITHIN) {
        Ok(Reply::Said(said)) => said,
        Ok(Reply::Done) => return Err(refused("ok\n")),
        Ok(Reply::Refused(text)) => return Err(refused(&text)),
        Err(error) => return Err(atomos_error::said(&error)),
    };
    let zones = atomos_unbound_control::reply::auth_zones(&said)
        .map_err(|error| atomos_error::said(&error))?;
    let mut written = String::new();
    for zone in zones {
        written.push_str(&atomos_unbound_control::command::absolute(&zone.name));
        written.push('\n');
    }
    out.write_all(written.as_bytes())
        .map_err(|error| format!("the zones were not written: {}", atomos_error::said(&error)))
}

/// `zone` in `view`, as the client takes them.
fn in_view(view: &str, zone: &str) -> Result<InView, String> {
    let view = View::new(view).map_err(|error| atomos_error::said(&error))?;
    let zone = zone
        .parse()
        .map_err(|error| format!("{zone:?} is no name: {}", atomos_error::said(&error)))?;
    InView::new(view, zone).map_err(|error| atomos_error::said(&error))
}

/// `command` told the resolver on `socket`: done only where it said `ok`.
fn told(socket: &Path, command: &Command) -> Result<(), String> {
    match atomos_unbound_control::tell(socket, command, WITHIN) {
        Ok(Reply::Done) => Ok(()),
        Ok(Reply::Said(text) | Reply::Refused(text)) => Err(refused(&text)),
        Err(error) => Err(atomos_error::said(&error)),
    }
}

/// That the resolver refused a command, with what it said, its lines
/// joined.
fn refused(text: &str) -> String {
    format!(
        "the resolver refused it: {}",
        text.lines().collect::<Vec<_>>().join("; ")
    )
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::thread::JoinHandle;

    use atomos_serving::accepting::Listener as _;

    use super::{flush_infra, list_auth_zones, verb, view_local_zone, view_local_zone_remove};

    /// A stand-in for Unbound on a socket in `directory`, which answers
    /// each connection, in turn, with the next of `answers`: the socket,
    /// and the request lines it read. It accepts as every listener of
    /// atomos's accepts, by atomos-serving (decision 0381).
    fn resolver(directory: &Path, answers: &[&'static str]) -> (PathBuf, JoinHandle<Vec<String>>) {
        let socket = directory.join("control");
        let listener = UnixListener::bind(&socket).expect("a socket of the test's own");
        let answers = answers.to_vec();
        let serving = std::thread::spawn(move || {
            answers
                .into_iter()
                .map(|answer| {
                    let stream = listener
                        .accept_stream()
                        .expect("asked")
                        .expect("a connection, waited for");
                    let mut line = String::new();
                    BufReader::new(&stream)
                        .read_line(&mut line)
                        .expect("a request");
                    (&stream).write_all(answer.as_bytes()).expect("answered");
                    line
                })
                .collect()
        });
        (socket, serving)
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|&word| word.to_owned()).collect()
    }

    /// Verifies: REQ-UNBOUND-2. Technique: partition. Oracle: specification.
    /// A breaker's zone set in a network's view and taken away again, each
    /// done where the resolver said `ok`, and refused where it named no such
    /// view.
    #[test]
    fn a_view_s_zone_is_set_and_taken_away_where_the_resolver_says_ok() {
        let directory =
            atomos_testkit::shallow::directory("testd-resolver").expect("a directory of its own");
        let (socket, serving) = resolver(
            directory.path(),
            &["ok\n", "ok\n", "no view with name: guests\n"],
        );
        assert_eq!(
            view_local_zone(
                &words(&["lan", "printer.club.example.", "always_nxdomain"]),
                &socket
            ),
            Ok(())
        );
        assert_eq!(
            view_local_zone_remove(&words(&["lan", "printer.club.example."]), &socket),
            Ok(())
        );
        assert_eq!(
            view_local_zone_remove(&words(&["guests", "printer.club.example."]), &socket),
            Err("the resolver refused it: no view with name: guests".to_owned())
        );
        assert_eq!(
            serving.join().expect("the stand-in"),
            [
                "UBCT1 view_local_zone lan printer.club.example always_nxdomain\n",
                "UBCT1 view_local_zone_remove lan printer.club.example\n",
                "UBCT1 view_local_zone_remove guests printer.club.example\n",
            ]
        );
    }

    /// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-3, REQ-UNBOUND-22. Technique:
    /// partition. Oracle: specification. What it does not read is refused
    /// before anything is told, each verb its own and another word none,
    /// and a resolver not running is said.
    #[test]
    fn arguments_it_does_not_read_are_refused_and_nothing_is_told() {
        let directory =
            atomos_testkit::shallow::directory("testd-resolver").expect("a directory of its own");
        let socket = directory.path().join("control");
        for (arguments, said) in [
            (
                &["lan", "a.example"][..],
                "usage: view-local-zone <view> <zone> <type>",
            ),
            (
                &["lan", "a.example", "refuse"],
                "\"refuse\" is no type of a local zone atomos sets",
            ),
            (
                &["a b", "a.example", "always_nxdomain"],
                "\"a b\" is no view's name: 1 to 63 ASCII letters, digits, '-', '_' or '.'",
            ),
            (&["lan", "a..b", "always_nxdomain"], "\"a..b\" is no name: "),
        ] {
            let why = view_local_zone(&words(arguments), &socket).expect_err("refused");
            assert!(why.starts_with(said), "{arguments:?}: {why}");
        }
        // A zone whose line, with the longest view's name, is longer than
        // Unbound reads: each byte a `(`, written as `\040`.
        let label = |length: usize| "\\040".repeat(length);
        let zone = format!("{0}.{0}.{0}.{1}.", label(63), label(60));
        let view = "v".repeat(63);
        let why = view_local_zone(&words(&[&view, &zone, "always_nxdomain"]), &socket)
            .expect_err("too long");
        assert!(why.starts_with("the zone "), "{why}");
        assert_eq!(
            view_local_zone_remove(&words(&["lan"]), &socket),
            Err("usage: view-local-zone-remove <view> <zone>".to_owned())
        );
        let why = view_local_zone_remove(&words(&["lan", "a.example"]), &socket)
            .expect_err("nobody listens");
        assert!(why.starts_with("Unbound's control socket "), "{why}");
        // Each verb its own; a word that is none of them refused.
        let mut out = Vec::new();
        for (word, said) in [
            (
                "view-local-zone",
                "usage: view-local-zone <view> <zone> <type>",
            ),
            (
                "view-local-zone-remove",
                "usage: view-local-zone-remove <view> <zone>",
            ),
            ("flush-infra", "usage: flush-infra all|<address>"),
            ("list-auth-zones", "usage: list-auth-zones"),
            ("flush", "\"flush\" is no verb of the resolver's"),
        ] {
            assert_eq!(
                verb(word, &words(&["a", "b", "c", "d"]), &socket, &mut out),
                Err(said.to_owned()),
                "{word}"
            );
        }
        assert_eq!(out, b"");
    }

    /// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-2, REQ-UNBOUND-22. Technique:
    /// partition. Oracle: specification. What the resolver learnt of the
    /// servers it asks forgotten, of all or of one by its address, done
    /// where it said `ok`; its zones listed, a name a line as `dig` reads
    /// one, none where it holds none.
    #[test]
    fn the_servers_are_forgotten_and_the_zones_listed_as_the_claim_asks() {
        let directory =
            atomos_testkit::shallow::directory("testd-resolver").expect("a directory of its own");
        let (socket, serving) = resolver(
            directory.path(),
            &[
                "ok\n",
                "ok\n",
                "error parsing ip addr: '9.9.9.9'\n",
                "feodo.threats.atomos.ts13.de.\tserial 3\t since 1798354245 2026-12-27T06:50:45\n\
                 a\\032b.example.\tno serial\n",
                "",
            ],
        );
        assert_eq!(flush_infra(&words(&["all"]), &socket), Ok(()));
        assert_eq!(flush_infra(&words(&["2001:db8::53"]), &socket), Ok(()));
        assert_eq!(
            flush_infra(&words(&["9.9.9.9"]), &socket),
            Err("the resolver refused it: error parsing ip addr: '9.9.9.9'".to_owned())
        );
        let mut out = Vec::new();
        assert_eq!(list_auth_zones(&[], &socket, &mut out), Ok(()));
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "feodo.threats.atomos.ts13.de.\na\\032b.example.\n"
        );
        let mut none = Vec::new();
        assert_eq!(list_auth_zones(&[], &socket, &mut none), Ok(()));
        assert_eq!(none, b"");
        assert_eq!(
            serving.join().expect("the stand-in"),
            [
                "UBCT1 flush_infra all\n",
                "UBCT1 flush_infra 2001:db8::53\n",
                "UBCT1 flush_infra 9.9.9.9\n",
                "UBCT1 list_auth_zones\n",
                "UBCT1 list_auth_zones\n",
            ]
        );
    }

    /// Verifies: REQ-UNBOUND-22. Technique: partition, fault-injection.
    /// Oracle: specification. What it does not read is refused before
    /// anything is told; a list that is none, a refusal, a resolver not
    /// running and an output that takes nothing are said.
    #[test]
    fn a_word_that_is_no_address_or_a_list_that_is_none_is_refused_and_said() {
        let directory =
            atomos_testkit::shallow::directory("testd-resolver").expect("a directory of its own");
        let socket = directory.path().join("control");
        for (arguments, said) in [
            (&[][..], "usage: flush-infra all|<address>"),
            (&["all", "9.9.9.9"], "usage: flush-infra all|<address>"),
            (&["some"], "\"some\" is neither all nor an address"),
            (
                &["9.9.9.9:53"],
                "\"9.9.9.9:53\" is neither all nor an address",
            ),
        ] {
            assert_eq!(
                flush_infra(&words(arguments), &socket),
                Err(said.to_owned()),
                "{arguments:?}"
            );
        }
        let mut out = Vec::new();
        assert_eq!(
            list_auth_zones(&words(&["all"]), &socket, &mut out),
            Err("usage: list-auth-zones".to_owned())
        );
        let why = list_auth_zones(&[], &socket, &mut out).expect_err("nobody listens");
        assert!(why.starts_with("Unbound's control socket "), "{why}");
        let (socket, serving) = resolver(
            directory.path(),
            &[
                "a.example. serial 1\n",
                "ok\n",
                "error unknown command\n",
                "a.example.\tserial 1\n",
            ],
        );
        assert_eq!(
            list_auth_zones(&[], &socket, &mut out),
            Err(
                "line 1 of Unbound's list of its authority zones is none it writes: \
                 \"a.example. serial 1\""
                    .to_owned()
            )
        );
        assert_eq!(
            list_auth_zones(&[], &socket, &mut out),
            Err("the resolver refused it: ok".to_owned())
        );
        assert_eq!(
            list_auth_zones(&[], &socket, &mut out),
            Err("the resolver refused it: error unknown command".to_owned())
        );
        assert_eq!(out, b"");
        // An output that takes nothing: the zones read, and not written.
        let mut full: &mut [u8] = &mut [];
        let why = list_auth_zones(&[], &socket, &mut full).expect_err("no room");
        assert!(why.starts_with("the zones were not written: "), "{why}");
        serving.join().expect("the stand-in");
    }
}
