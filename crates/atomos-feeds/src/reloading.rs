// SPDX-License-Identifier: Apache-2.0

//! The resolver's loader, `atomos-feeds reload <zone>...` (decision 0089),
//! which its path unit starts while the fetcher's request
//! [`crate::program::CHANGED`] is there, once `atomos-feeds take changed`
//! took it: Unbound told to read each zone the unit names again -- each
//! resolved feed's, then the versions' zone, last -- over its control
//! socket, by atomos's own client ([`atomos_unbound_control`], decision
//! 0313).
//!
//! Each zone is told apart from the others, as each feed is fetched apart:
//! a zone Unbound does not read is said at `error`, and the zones after it
//! are read all the same, so that one feed's file never keeps the others'
//! lists stale. A feed never fetched has no file yet, which Unbound reads
//! as an empty zone: no failure. The run exits 0 where Unbound read every
//! zone, and 2 where it did not read one or could not be told -- its unit
//! fails, and the next change starts it again.

use std::time::Duration;

use atomos_dns::name::Name;
use atomos_journal::Priority;
use atomos_terminal_text::Foreign;
use atomos_unbound_control::command::Command;
use atomos_unbound_control::reply::Reply;

use crate::program::{Context, say};

/// How long Unbound is given to read one zone and answer, on a machine
/// under load too. A oneshot's start has no time limit of its own by
/// default: the run is bounded by this for each zone its unit names.
pub const WITHIN: Duration = Duration::from_secs(60);

/// The reload's run of `zones`, in their order, in `context`, saying what
/// it does to `journal`: its exit status.
pub fn run(zones: &[Name], context: &Context, journal: &mut dyn atomos_journal::Journal) -> u8 {
    let mut status = 0;
    for zone in zones {
        let told = atomos_unbound_control::tell(
            &context.control,
            &Command::AuthZoneReload(zone.clone()),
            WITHIN,
        );
        match told {
            Ok(Reply::Done) => say(
                journal,
                Priority::Info,
                format_args!("the resolver read {zone} again"),
            ),
            Ok(Reply::Said(text)) => say(
                journal,
                Priority::Notice,
                format_args!("the resolver read {zone} again: {}", one_value(&text)),
            ),
            Ok(Reply::Refused(text)) => {
                status = 2;
                say(
                    journal,
                    Priority::Error,
                    format_args!(
                        "the resolver did not read {zone} again: {}",
                        one_value(&text)
                    ),
                );
            }
            Err(error) => {
                status = 2;
                say(
                    journal,
                    Priority::Error,
                    format_args!(
                        "the resolver could not be told to read {zone} again: {}",
                        atomos_error::said(&error)
                    ),
                );
            }
        }
    }
    status
}

/// What Unbound said, its answer's last line feed -- the end its protocol
/// gives every line -- left off, as one quoted value (§6b,
/// `Foreign::quoted`): its lines and every control escaped, so that it is
/// one journal line, whose priority no line of Unbound's can set.
fn one_value(text: &str) -> String {
    Foreign::new(text.strip_suffix('\n').unwrap_or(text).as_bytes()).quoted()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};

    use crate::program::{Context, run};

    /// A context whose resolver's control socket is `control`, and nothing
    /// else a reload reads.
    fn context(directory: &Path, control: PathBuf) -> Context {
        Context {
            settings: directory.join("no settings"),
            directory: directory.join("state"),
            requests: directory.join("requests"),
            credentials: None,
            transaction: directory.join("sets.nft"),
            metrics: directory.join("sets.prom"),
            floor: directory.join("floor"),
            control,
            forgetting: Box::new(|_| Ok(0)),
            client: atomos_https::Client::new(
                atomos_http_agent::policy::FEEDS,
                Checked::Not(Unchecked::TestAuthority),
            ),
            now: 0,
            url: Box::new(crate::feed::Feed::urls),
            resolving: Box::new(|_| Vec::new()),
            data: crate::data::run::Context::of_the_machine(
                0,
                Checked::Not(Unchecked::TestAuthority),
            ),
        }
    }

    /// A stand-in for Unbound on a socket in `directory`, which answers
    /// each connection, in turn, with the next of `answers`: the socket, and
    /// the command lines it read.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn resolver(
        directory: &Path,
        answers: &[&'static str],
    ) -> (PathBuf, std::thread::JoinHandle<Vec<String>>) {
        let socket = directory.join("control");
        let listener = UnixListener::bind(&socket).expect("a socket of the test's own");
        let answers = answers.to_vec();
        let serving = std::thread::spawn(move || {
            answers
                .into_iter()
                .map(|answer| {
                    let (stream, _) = listener.accept().expect("a connection");
                    let mut reader = BufReader::new(&stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("a request");
                    (&stream).write_all(answer.as_bytes()).expect("answered");
                    line
                })
                .collect()
        });
        (socket, serving)
    }

    /// `atomos-feeds reload` with `zones`, in `context`: its exit status,
    /// and what it said.
    fn reloading(zones: &[&str], context: &Context) -> (u8, String) {
        let mut journal = Vec::new();
        let arguments = ["atomos-feeds", "reload"]
            .iter()
            .chain(zones)
            .map(OsString::from);
        let status = run(
            arguments,
            context,
            (&mut &b""[..], &mut std::io::sink()),
            &mut journal,
        );
        (status, String::from_utf8(journal).expect("text"))
    }

    /// A directory of the test's own, shallow: a socket's address holds
    /// 108 bytes (§5d rule 31).
    fn scratch() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("atomos-feeds-reload")
            .expect("a directory of the test's own")
    }

    /// Verifies: REQ-UNBOUND-5. Technique: scenario. Oracle: specification.
    #[test]
    fn each_zone_is_told_in_the_unit_s_order_with_the_versions_last() {
        let directory = scratch();
        let (socket, serving) = resolver(
            directory.path(),
            &[
                "ok\n",
                "urlhaus.threats.atomos.ts13.de: ZONEMD verification successful\nok\n",
                "ok\n",
            ],
        );
        let (status, said) = reloading(
            &[
                "feodo.threats.atomos.ts13.de",
                "urlhaus.threats.atomos.ts13.de",
                crate::zone::VERSIONS,
            ],
            &context(directory.path(), socket),
        );
        assert_eq!(status, 0, "{said}");
        assert_eq!(
            serving.join().expect("the stand-in"),
            [
                "UBCT1 auth_zone_reload feodo.threats.atomos.ts13.de\n",
                "UBCT1 auth_zone_reload urlhaus.threats.atomos.ts13.de\n",
                "UBCT1 auth_zone_reload versions.threats.atomos.ts13.de\n",
            ]
        );
        assert_eq!(
            said,
            "<6>atomos-feeds: the resolver read feodo.threats.atomos.ts13.de again\n\
             <5>atomos-feeds: the resolver read urlhaus.threats.atomos.ts13.de again: \
             \"urlhaus.threats.atomos.ts13.de: ZONEMD verification successful\\nok\"\n\
             <6>atomos-feeds: the resolver read versions.threats.atomos.ts13.de again\n"
        );
    }

    /// Verifies: REQ-UNBOUND-5. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_zone_the_resolver_does_not_read_fails_the_run_and_the_rest_are_read() {
        let directory = scratch();
        let (socket, serving) = resolver(
            directory.path(),
            &[
                "error failed to read feodo.threats.atomos.ts13.de\n",
                "ok\n",
            ],
        );
        let (status, said) = reloading(
            &["feodo.threats.atomos.ts13.de", crate::zone::VERSIONS],
            &context(directory.path(), socket),
        );
        assert_eq!(status, 2);
        assert_eq!(serving.join().expect("the stand-in").len(), 2);
        assert_eq!(
            said,
            "<3>atomos-feeds: the resolver did not read feodo.threats.atomos.ts13.de again: \
             \"error failed to read feodo.threats.atomos.ts13.de\"\n\
             <6>atomos-feeds: the resolver read versions.threats.atomos.ts13.de again\n"
        );
    }

    /// Verifies: REQ-UNBOUND-5. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_resolver_that_cannot_be_reached_fails_the_run_saying_so() {
        let directory = scratch();
        let control = directory.path().join("control");
        let (status, said) = reloading(
            &[crate::zone::VERSIONS],
            &context(directory.path(), control.clone()),
        );
        assert_eq!(status, 2);
        assert!(
            said.starts_with(&format!(
                "<3>atomos-feeds: the resolver could not be told to read \
                 versions.threats.atomos.ts13.de again: Unbound's control socket {} could not \
                 be reached: ",
                control.display()
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-UNBOUND-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_reload_of_no_zone_or_of_no_name_is_refused_before_anything_is_told() {
        let directory = scratch();
        let context = context(directory.path(), directory.path().join("control"));
        for zones in [&[][..], &["a..b"], &["feodo.threats.atomos.ts13.de", "a\\"]] {
            let (status, said) = reloading(zones, &context);
            assert_eq!(status, 2, "{zones:?}");
            let asked: Vec<OsString> = ["reload"].iter().chain(zones).map(OsString::from).collect();
            assert_eq!(
                said,
                format!(
                    "<3>atomos-feeds: asked {asked:?}: atomos-feeds is started as `fetch`, \
                     `load`, `settle`, `metrics`, `take changed`, `take listed`, `reload` and \
                     the zones it names, or `data` and the program it fetches for, by its \
                     units\n"
                )
            );
        }
        // A word that is no text is no name.
        let mut journal = Vec::new();
        let arguments = [
            OsString::from("atomos-feeds"),
            OsString::from("reload"),
            <OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xff]),
        ];
        assert_eq!(
            run(
                arguments,
                &context,
                (&mut &b""[..], &mut std::io::sink()),
                &mut journal
            ),
            2
        );
    }
}
