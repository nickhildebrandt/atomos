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
//!   again.
//!
//! Each done only where Unbound said `ok`: a view it has not, which its own
//! client calls done, fails the breaker here.

use std::path::Path;
use std::time::Duration;

use atomos_unbound_control::command::{Command, InView, LocalZoneType, View};
use atomos_unbound_control::reply::Reply;

/// How long the resolver is given to answer: it sets a zone in memory.
const WITHIN: Duration = Duration::from_secs(10);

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
        Ok(Reply::Said(text) | Reply::Refused(text)) => Err(format!(
            "the resolver refused it: {}",
            text.lines().collect::<Vec<_>>().join("; ")
        )),
        Err(error) => Err(atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::thread::JoinHandle;

    use atomos_serving::accepting::Listener as _;

    use super::{view_local_zone, view_local_zone_remove};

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

    /// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-3. Technique: partition. Oracle:
    /// specification. What it does not read is refused before anything is
    /// told, and a resolver not running is said.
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
    }
}
