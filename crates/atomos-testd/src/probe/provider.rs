// SPDX-License-Identifier: Apache-2.0

//! The provider the machine keeps its domain with (Q-135), which the prober
//! stands for on the side of its way out, and what it holds.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_dns::name::Name;

use super::world::{certified_apart, on_the_loopback, the_world_s_zone, where_the_world_has};
use super::{KEEPING, Prober, RUN, as_argument, itself};
use crate::answer::{Answer, start, value};

impl Prober {
    /// The provider the machine keeps its domain with (Q-135), on the side of
    /// the way out -- the machine's way to the internet -- at each
    /// host it is asked at, by the address the world's zone gives the name:
    /// dyndns2's update and the address `address_from` asks for over HTTPS,
    /// this daemon holding the TLS with the certificate the world's clock is
    /// served with, as a server of the outside speaks it; the zone's primary
    /// server for an RFC 2136 update, this daemon again, holding DNS over
    /// TLS (RFC 7858) under the same certificate, which it reads beside the
    /// terms. What it was told is kept in its directory, which the claim
    /// that the record is kept asks.
    pub(super) fn provide(&mut self, handed: &str, certified: &str) -> Result<(), String> {
        if handed.is_empty() {
            return Ok(());
        }
        let terms = crate::provider::Terms::read(handed)?;
        let Some((namespace, target)) = self.way_out() else {
            self.provided = Err(
                "the machine keeps its domain with a provider on the internet, and the prober is \
                 not its way to it"
                    .to_owned(),
            );
            return Ok(());
        };
        let places = places(&terms.serves, &the_world_s_zone()?)?;
        let directory = Path::new(RUN).join("provider");
        crate::restricted::directory(&directory)?;
        crate::restricted::file(&directory.join(crate::provider::TERMS), handed.as_bytes())?;
        let _ = std::fs::remove_file(directory.join(crate::provider::RECORD));
        let rfc2136 = matches!(terms.update, crate::provider::Update::Rfc2136 { .. });
        let myself = as_argument(&itself()?)?;
        // Written once, before any place's server starts: each reads them as
        // it starts, and a file written again under one already started
        // could be read empty or half.
        certified_apart(&directory, certified, "the world's provider")?;
        for place in places {
            on_the_loopback(&namespace, *place.at.ip())?;
            let argv = provider_server(
                (*place.at.ip(), place.at.port()),
                &myself,
                &directory,
                (place.update && rfc2136, place.asked),
            );
            let mut within = vec!["ip", "netns", "exec", &namespace];
            within.extend(argv.iter().map(String::as_str));
            self.running.push(start(&within)?);
        }
        self.provided = Ok((directory, target));
        Ok(())
    }
}

/// What the daemon at `myself` is told to be the provider at `place` with,
/// from the terms in `directory`: the zone's primary server where it takes
/// an RFC 2136 update there, `zone_server`, and its HTTPS otherwise --
/// answering where a machine asks from too, where `asked`, by `--address`.
/// Both hold the TLS themselves, under the world's certificate and its key
/// written beside the terms.
fn provider_server(
    (address, port): (Ipv4Addr, u16),
    myself: &str,
    directory: &Path,
    (zone_server, asked): (bool, bool),
) -> Vec<String> {
    let command = if zone_server {
        "serve-update"
    } else {
        "serve-provider"
    };
    let mut argv = vec![myself.to_owned(), command.to_owned()];
    if asked && !zone_server {
        argv.push("--address".to_owned());
    }
    argv.extend([format!("{address}:{port}"), directory.display().to_string()]);
    argv
}

/// One place the provider is asked at: an address and a port, a listener
/// of its own, and whether the update, the address a machine asks from, or
/// both are asked for there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    at: SocketAddrV4,
    update: bool,
    asked: bool,
}

/// Where the provider that `serves` is asked, a host each at the address
/// `zone` gives its name -- or the address it is written as -- in the order
/// the terms first name them: one name asked for both at one place is one
/// place. Or the host the world has no address for.
fn places(
    serves: &[crate::provider::Served],
    zone: &crate::dns::Zone,
) -> Result<Vec<Place>, String> {
    let mut places: Vec<Place> = Vec::new();
    for served in serves {
        let address = where_the_world_has(zone, &served.host)
            .ok_or_else(|| format!("the world has no address for {}", served.host))?;
        let at = SocketAddrV4::new(address, served.port);
        match places.iter_mut().find(|place| place.at == at) {
            Some(place) if served.update => place.update = true,
            Some(place) => place.asked = true,
            None => places.push(Place {
                at,
                update: served.update,
                asked: !served.update,
            }),
        }
    }
    Ok(places)
}

/// Whether the provider in `directory` holds `domain` at `target`, the
/// machine's address as the world sees it, and at nothing else: asked again
/// for a while, as a program that just started is still learning its address
/// and keeping it.
pub(super) fn kept(directory: &Path, domain: &str, target: Ipv4Addr) -> Answer {
    kept_by(
        directory,
        (domain, target),
        (Instant::now, |pause: Duration| {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the provider's record of the domain; the \
                          event would be the record file's write, which inotify(7) reports"
            )]
            std::thread::sleep(pause);
        }),
    )
}

/// How long the provider's record is waited for between two reads.
const REREAD: Duration = Duration::from_secs(1);

/// [`kept`], on the clock `now` reads and `pause` waits on: read again every
/// [`REREAD`] until it holds the machine's address alone, for [`KEEPING`] at
/// the most.
fn kept_by(
    directory: &Path,
    (domain, target): (&str, Ipv4Addr),
    (now, mut pause): (impl Fn() -> Instant, impl FnMut(Duration)),
) -> Answer {
    let terms = std::fs::read_to_string(directory.join(crate::provider::TERMS))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|text| crate::provider::Terms::read(&text));
    match terms {
        Ok(terms) if domain.parse::<Name>().ok().as_ref() == Some(&terms.domain) => {}
        Ok(terms) => {
            return Answer::Failed(format!(
                "the provider keeps {}, and the claim is of {domain}",
                terms.domain
            ));
        }
        Err(why) => return Answer::Failed(why),
    }
    let started = now();
    loop {
        let held = crate::provider::record(directory);
        if held == [target] {
            return Answer::Ok(value(format!("the provider holds {domain} at {target}")));
        }
        if now() - started >= KEEPING {
            return unkept(domain, target, &held);
        }
        pause(REREAD);
    }
}

/// The answer where the provider still does not hold `domain` at `target`
/// alone once it was waited for, holding `held`: no answer where it holds
/// nothing -- the machine never told it, nothing arrived -- and another
/// answer where it holds another address, or more than the one.
fn unkept(domain: &str, target: Ipv4Addr, held: &[Ipv4Addr]) -> Answer {
    if held.is_empty() {
        return Answer::Silent(format!(
            "the provider was never told where {domain} is; the machine is at {target}"
        ));
    }
    Answer::Failed(format!(
        "the provider holds {domain} at {}, and the machine is at {target}",
        held.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_monotonic::{Clock, Moved, Now};

    use super::super::KEEPING;
    use super::super::tests::standing_nowhere;
    use super::{Place, REREAD, kept, kept_by, places, provider_server, unkept};
    use crate::answer::{Answer, value};
    use crate::program::tests::reached;
    use crate::provider::{RECORD, Served, TERMS, Terms};

    /// The terms of a provider of dyndns2, `example.org` kept with it, as
    /// `atomos test` writes them (src/provider.rs, `Terms::read`): its update
    /// and the address a machine asks from on one host and port, and the
    /// update again on a port of its own.
    const DYNDNS2: &str = "domain\texample.org\n\
                           dyndns2\t/nic/update\tBasic dXNlcjpwYXNz\n\
                           serve\tupdate\tdyn.example.net\t443\n\
                           serve\taddress\tdyn.example.net\t443\n\
                           serve\tupdate\t198.51.100.7\t8443\n";

    /// The machine's address as the world sees it.
    const TARGET: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);

    /// A provider's directory holding `terms`, and the record `held`, an
    /// address a line, as the provider keeps it (src/provider.rs, `keep`).
    fn provider(terms: &str, held: Option<&str>) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(directory.path().join(TERMS), terms).expect("the terms");
        if let Some(held) = held {
            std::fs::write(directory.path().join(RECORD), held).expect("the record");
        }
        directory
    }

    /// The answer of a record that holds `example.org` at [`TARGET`]: what
    /// the provider holds, its raw answer.
    fn held() -> Answer {
        Answer::Ok(value("the provider holds example.org at 198.18.0.10"))
    }

    /// [`kept_by`] on `clock`.
    fn kept_on(directory: &Path, wanted: (&str, Ipv4Addr), clock: &impl Clock) -> Answer {
        kept_by(
            directory,
            wanted,
            (|| clock.now(), |pause: Duration| clock.pause(pause)),
        )
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-135, the prober stands for the provider only where the machine keeps its domain with
    /// one, and only as its way out.
    ///
    /// The cases: nothing handed, terms refused, terms read where the prober is no way out.
    ///
    /// Decided by: the terms' reader's refusal (`Terms::read`), and the reason every claim of
    /// the provider answers.
    #[test]
    fn a_provider_is_stood_for_only_where_it_is_handed_and_the_prober_is_the_way_out() {
        let mut prober = standing_nowhere();
        assert_eq!(prober.provide("", ""), Ok(()));
        assert_eq!(prober.provided, Err("no provider handed".to_owned()));

        assert_eq!(
            prober.provide("domain\texample.org\n", ""),
            Err("the provider's terms say no way to update".to_owned())
        );
        assert_eq!(prober.provided, Err("no provider handed".to_owned()));

        assert_eq!(prober.provide(DYNDNS2, ""), Ok(()));
        assert_eq!(
            prober.provided,
            Err(
                "the machine keeps its domain with a provider on the internet, and the prober \
                 is not its way to it"
                    .to_owned()
            )
        );
        assert!(prober.running.is_empty());
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-135, one listener for each address and port the provider is asked at -- a socket binds
    /// one -- serving each thing asked there.
    ///
    /// The cases: one host and port asked for both, a host written as its address, a port of
    /// its own, and a host the world does not have.
    ///
    /// Decided by: the world's zone (a record a line, RFC 1035's type A as 1) and the terms'
    /// order.
    #[test]
    fn a_provider_is_asked_at_one_place_for_each_address_and_port() {
        let zone = crate::dns::Zone::read("dyn.example.net. 1 300 c6336401\n").expect("a zone");
        let terms = Terms::read(DYNDNS2).expect("the terms");
        let at = |address: [u8; 4], port| SocketAddrV4::new(Ipv4Addr::from(address), port);
        assert_eq!(
            places(&terms.serves, &zone),
            Ok(vec![
                Place {
                    at: at([198, 51, 100, 1], 443),
                    update: true,
                    asked: true
                },
                Place {
                    at: at([198, 51, 100, 7], 8443),
                    update: true,
                    asked: false
                },
            ])
        );
        // The address first, the update after it, at one place: one place.
        let asked_first = [false, true].map(|update| Served {
            update,
            host: "dyn.example.net".to_owned(),
            port: 443,
        });
        assert_eq!(
            places(&asked_first, &zone),
            Ok(vec![Place {
                at: at([198, 51, 100, 1], 443),
                update: true,
                asked: true
            }])
        );
        let unknown = [Served {
            update: false,
            host: "ip.example.com".to_owned(),
            port: 443,
        }];
        assert_eq!(
            places(&unknown, &zone),
            Err("the world has no address for ip.example.com".to_owned())
        );
    }

    /// Technique: partition, boundary. Oracle: specification.
    ///
    /// Q-135, the record holds the domain at the machine's address and at nothing else.
    ///
    /// The cases: of the record (the address alone, it among others, others, nothing) and
    /// boundary (the wait's end, [`KEEPING`]).
    ///
    /// Decided by: the claim's text, and a clock that moves only by the waits; a record
    /// that holds nothing is no answer ([`unkept`]).
    #[test]
    fn the_record_holds_only_where_it_names_the_machine_s_address_alone() {
        for (held, waited, answer) in [
            ("198.18.0.10\n", Duration::ZERO, held()),
            (
                "198.18.0.10\n198.18.0.11\n",
                KEEPING,
                Answer::Failed(
                    "the provider holds example.org at 198.18.0.10, 198.18.0.11, and the \
                     machine is at 198.18.0.10"
                        .to_owned(),
                ),
            ),
            (
                "198.18.0.11\n",
                KEEPING,
                Answer::Failed(
                    "the provider holds example.org at 198.18.0.11, and the machine is at \
                     198.18.0.10"
                        .to_owned(),
                ),
            ),
            (
                "",
                KEEPING,
                Answer::Silent(
                    "the provider was never told where example.org is; the machine is at \
                     198.18.0.10"
                        .to_owned(),
                ),
            ),
        ] {
            let directory = provider(DYNDNS2, Some(held));
            let clock = Moved::new();
            let started = clock.now();
            assert_eq!(
                kept_on(directory.path(), ("example.org", TARGET), &clock),
                answer,
                "{held:?}"
            );
            assert_eq!(clock.now() - started, waited, "{held:?}");
        }
        // Read on the machine's own clock where it holds at once.
        let directory = provider(DYNDNS2, Some("198.18.0.10\n"));
        assert_eq!(kept(directory.path(), "example.org", TARGET), held());
    }

    /// A clock that moves by its waits, and has the provider told the
    /// machine's address at the first of them.
    #[derive(Debug)]
    struct Told<'a> {
        moved: Moved,
        record: &'a Path,
        given: Cell<bool>,
    }

    impl Now for Told<'_> {
        fn now(&self) -> Instant {
            self.moved.now()
        }

        fn monotonic(&self) -> Result<Duration, atomos_syscall_process::Errno> {
            self.moved.monotonic()
        }

        fn boot(&self) -> Result<Duration, atomos_syscall_process::Errno> {
            self.moved.boot()
        }
    }

    impl Clock for Told<'_> {
        fn pause(&self, pause: Duration) {
            self.moved.pause(pause);
            if !self.given.replace(true) {
                std::fs::write(self.record, "198.18.0.10\n").expect("the record told");
            }
        }
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// Q-135, a program that just started is still learning its address: the record is read
    /// again until it is kept.
    ///
    /// The cases: never told, then told.
    ///
    /// Decided by: held after one wait of [`REREAD`].
    #[test]
    fn a_record_kept_while_it_is_waited_for_holds_at_the_next_read() {
        let directory = provider(DYNDNS2, None);
        let clock = Told {
            moved: Moved::new(),
            record: &directory.path().join(RECORD),
            given: Cell::new(false),
        };
        let started = clock.now();
        assert_eq!(
            kept_on(directory.path(), ("example.org", TARGET), &clock),
            held()
        );
        assert_eq!(clock.now() - started, REREAD);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-135, the claim is of the domain the provider keeps.
    ///
    /// The cases: another domain, terms not there, terms refused.
    ///
    /// Decided by: the claim's text, the reader's refusal and the file system's error, said
    /// whole (§5d rule 39).
    #[test]
    fn a_record_of_another_domain_or_of_no_terms_is_not_asked() {
        let clock = Moved::new();
        let directory = provider(DYNDNS2, Some("198.18.0.10\n"));
        assert_eq!(
            kept_on(directory.path(), ("example.net", TARGET), &clock),
            Answer::Failed(
                "the provider keeps example.org, and the claim is of example.net".to_owned()
            )
        );
        let refused = provider("domain\texample.org\n", Some("198.18.0.10\n"));
        assert_eq!(
            kept_on(refused.path(), ("example.org", TARGET), &clock),
            Answer::Failed("the provider's terms say no way to update".to_owned())
        );
        let none = tempfile::tempdir().expect("a directory of the test's own");
        let unread = std::fs::read_to_string(none.path().join(TERMS))
            .expect_err("no terms in an empty directory");
        assert_eq!(
            kept_on(none.path(), ("example.org", TARGET), &clock),
            Answer::Failed(atomos_error::said(&unread))
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-135, a `kept` claim is asked of the provider the prober stands for, where it stands for
    /// one: the record it holds read at once.
    ///
    /// The cases: the domain it keeps, held at the machine's address; another domain.
    ///
    /// Decided by: the record the provider holds, and the claim's text.
    #[test]
    fn a_kept_claim_is_asked_of_the_provider_the_prober_stands_for() {
        let directory = provider(DYNDNS2, Some("198.18.0.10\n"));
        let mut prober = standing_nowhere();
        prober.provided = Ok((directory.path().to_path_buf(), TARGET));
        let asked = |domain: &str| {
            prober.answered(
                &crate::program::tests::claimed("dyndns:kept", "kept", &[domain]),
                false,
            )
        };
        assert_eq!(asked("example.org"), Some(held()));
        assert_eq!(
            asked("example.net"),
            Some(Answer::Failed(
                "the provider keeps example.org, and the claim is of example.net".to_owned()
            ))
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the zone's server, and
    /// the HTTPS each way: with `--address` and without. Oracle:
    /// specification (the daemon's tree reads each as the command meant).
    #[test]
    fn the_provider_is_its_zone_server_or_its_https_each_holding_its_tls_itself() {
        let told = |kind| {
            provider_server(
                (Ipv4Addr::new(198, 19, 0, 7), 443),
                "/usr/bin/atomos-testd",
                Path::new("/run/p"),
                kind,
            )
        };
        let zone_server = [
            "/usr/bin/atomos-testd",
            "serve-update",
            "198.19.0.7:443",
            "/run/p",
        ];
        // The zone's server answers no address, even where one is asked
        // at its place.
        assert_eq!(told((true, true)), zone_server);
        assert_eq!(told((true, false)), zone_server);
        assert_eq!(
            told((false, false)),
            [
                "/usr/bin/atomos-testd",
                "serve-provider",
                "198.19.0.7:443",
                "/run/p"
            ]
        );
        assert_eq!(
            told((false, true)),
            [
                "/usr/bin/atomos-testd",
                "serve-provider",
                "--address",
                "198.19.0.7:443",
                "/run/p",
            ]
        );
        for (kind, command) in [
            ((true, false), "serve-update"),
            ((false, false), "serve-provider"),
            ((false, true), "serve-provider"),
        ] {
            assert_eq!(
                reached(&told(kind), "/usr/bin/atomos-testd"),
                [command],
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_record_never_told_is_no_answer_and_another_address_another_answer() {
        // Technique: partition by what the provider holds once waited for.
        // Oracle: the outcome rules of M3.226 -- an update that never
        // arrived is no answer; an address the machine is not at, another.
        let target = Ipv4Addr::new(203, 0, 113, 7);
        assert_eq!(
            unkept("home.example.org", target, &[]),
            Answer::Silent(
                "the provider was never told where home.example.org is; the machine is at \
                 203.0.113.7"
                    .to_owned()
            )
        );
        assert_eq!(
            unkept(
                "home.example.org",
                target,
                &[Ipv4Addr::new(203, 0, 113, 9), target]
            ),
            Answer::Failed(
                "the provider holds home.example.org at 203.0.113.9, 203.0.113.7, and the \
                 machine is at 203.0.113.7"
                    .to_owned()
            )
        );
    }
}
