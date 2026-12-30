// SPDX-License-Identifier: Apache-2.0

//! The provider the machine keeps its domain with (Q-135), which the prober
//! stands for on the side of its way out, and what it holds.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_dns::name::Name;

use super::world::{
    Certified, certified_apart, on_the_loopback, the_world_s_zone, where_the_world_has,
};
use super::{KEEPING, Prober, RUN};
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
    pub(super) fn provide(&mut self, handed: &str, certified: &Certified) -> Result<(), String> {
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
        let zone = the_world_s_zone()?;
        let directory = Path::new(RUN).join("provider");
        crate::restricted::directory(&directory)?;
        crate::restricted::file(&directory.join(crate::provider::TERMS), handed.as_bytes())?;
        let _ = std::fs::remove_file(directory.join(crate::provider::RECORD));
        let rfc2136 = matches!(terms.update, crate::provider::Update::Rfc2136 { .. });
        let myself = std::env::current_exe()
            .map_err(|error| format!("the daemon's own path: {}", atomos_error::said(&error)))?
            .to_string_lossy()
            .into_owned();
        // A host each, at its address, and a listener for each address and
        // port: one name asked for both at one place is one listener.
        let mut places: Vec<(Ipv4Addr, u16, bool, bool)> = Vec::new();
        for served in &terms.serves {
            let address = where_the_world_has(&zone, &served.host)
                .ok_or_else(|| format!("the world has no address for {}", served.host))?;
            match places
                .iter_mut()
                .find(|(at, port, ..)| (*at, *port) == (address, served.port))
            {
                Some(place) if served.update => place.2 = true,
                Some(place) => place.3 = true,
                None => places.push((address, served.port, served.update, !served.update)),
            }
        }
        // Written once, before any place's server starts: each reads them as
        // it starts, and a file written again under one already started
        // could be read empty or half.
        certified_apart(&directory, certified, "the world's provider")?;
        for (address, port, update, asked) in places {
            on_the_loopback(&namespace, address)?;
            let argv = provider_server(
                (address, port),
                &myself,
                &directory,
                (update && rfc2136, asked),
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

/// Whether the provider in `directory` holds `domain` at `target`, the
/// machine's address as the world sees it, and at nothing else: asked again
/// for a while, as a program that just started is still learning its address
/// and keeping it.
pub(super) fn kept(directory: &Path, domain: &str, target: Ipv4Addr) -> Answer {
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
    let started = std::time::Instant::now();
    loop {
        let held = crate::provider::record(directory);
        if held == [target] {
            return Answer::Ok(value(format!("the provider holds {domain} at {target}")));
        }
        if started.elapsed() >= KEEPING {
            return unkept(domain, target, &held);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the provider's record of the domain; the event would be the \
                      record file's write, which inotify(7) reports"
        )]
        std::thread::sleep(Duration::from_secs(1));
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
    use std::net::Ipv4Addr;
    use std::path::Path;

    use super::unkept;
    use crate::answer::Answer;
    use crate::program::tests::reached;

    /// Verifies: REQ-ARG-17. Technique: partition -- the zone's server, and
    /// the HTTPS each way: with `--address` and without. Oracle:
    /// specification (the daemon's tree reads each as the command meant).
    #[test]
    fn the_provider_is_its_zone_server_or_its_https_each_holding_its_tls_itself() {
        let told = |kind| {
            super::provider_server(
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
