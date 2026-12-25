// SPDX-License-Identifier: Apache-2.0

//! The provider the machine keeps its domain with (Q-135), which the prober
//! stands for on the side of its way out, and what it holds.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_dns::name::Name;

use super::world::{certified_apart, on_the_loopback, the_world_s_zone, where_the_world_has};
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
/// answering where a machine asks from too, where `asked`. Both hold the TLS
/// themselves, under the world's certificate and its key written beside the
/// terms.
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
    let mut argv = vec![
        myself.to_owned(),
        command.to_owned(),
        format!("{address}:{port}"),
        directory.display().to_string(),
    ];
    if asked && !zone_server {
        argv.push("address".to_owned());
    }
    argv
}

/// Whether the provider in `directory` holds `domain` at `target`, the
/// machine's address as the world sees it, and at nothing else: waited for
/// [`KEEPING`], as a program that just started is still learning its address
/// and keeping it.
pub(super) fn kept(directory: &Path, domain: &str, target: Ipv4Addr) -> Answer {
    kept_within(directory, (domain, target), KEEPING)
}

/// [`kept`], waited for `keeping`: the record read once, and again each
/// time the provider writes it -- a file written beside it and moved in
/// ([`crate::provider::RECORD`]), or one written in place -- as the event
/// loop's watch of the file tells it ([`atomos_event_loop::FileWatch`]),
/// made before the first read, so that no write between the read and the
/// wait goes untold.
fn kept_within(directory: &Path, (domain, target): (&str, Ipv4Addr), keeping: Duration) -> Answer {
    use atomos_event_loop::{EventLoop, FileWatch};

    let deadline = std::time::Instant::now() + keeping;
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
    let watched = EventLoop::<bool>::new().and_then(|watching| {
        watching.handle().insert_source(
            FileWatch::file(&directory.join(crate::provider::RECORD))?,
            |_, written: &mut bool| *written = true,
        )?;
        Ok(watching)
    });
    let mut watching = match watched {
        Ok(watching) => watching,
        Err(error) => {
            return Answer::Failed(crate::answer::failed(format_args!(
                "{} was not watched for the provider's record",
                directory.display()
            ))(error));
        }
    };
    loop {
        let held = crate::provider::record(directory);
        if held == [target] {
            return Answer::Ok(value(format!("the provider holds {domain} at {target}")));
        }
        let mut written = false;
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if let Err(error) = watching.dispatch(Some(left), &mut written) {
            return Answer::Failed(crate::answer::failed(
                "the provider's record was not waited for",
            )(error));
        }
        if !written && std::time::Instant::now() >= deadline {
            return Answer::Failed(if held.is_empty() {
                format!("the provider was never told where {domain} is; the machine is at {target}")
            } else {
                format!(
                    "the provider holds {domain} at {}, and the machine is at {target}",
                    held.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    use atomos_testkit::blocked::Task;
    use atomos_testkit::timeout::Timeout;

    use super::kept_within;
    use crate::answer::Answer;

    /// The machine's address as the world sees it.
    const TARGET: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);

    /// The answer of a record that holds [`TARGET`] for the test's domain.
    fn provider_holds_target() -> Answer {
        Answer::Ok(crate::answer::value(format!(
            "the provider holds office.example.com at {TARGET}"
        )))
    }

    /// A provider's directory with its terms, keeping `office.example.com`.
    fn provider() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(
            directory.path().join(crate::provider::TERMS),
            "domain\toffice.example.com\ndyndns2\t/nic/update\tBasic eDp5\n",
        )
        .expect("written");
        directory
    }

    /// The record kept as the provider keeps it: written beside, moved in.
    fn keep(directory: &std::path::Path, record: &str) {
        atomos_syscall_process::replacement::replace(
            &directory.join(crate::provider::RECORD),
            atomos_syscall_process::replacement::Attributes::mode(0o644),
            atomos_syscall_process::replacement::Existing::Replaced,
            |mut file| std::io::Write::write_all(&mut file, record.as_bytes()),
        )
        .expect("moved in");
    }

    /// State transition, oracle inotify(7) through the event loop's watch:
    /// a record kept already holds at once, and one the provider moves in
    /// while the claim waits wakes the wait, long before its bound --
    /// through a first record of another address, which is read and waited
    /// past.
    #[test]
    fn a_record_moved_in_while_the_claim_waits_is_read_at_once() {
        let directory = provider();
        keep(directory.path(), "203.0.113.10\n");
        let bound = Timeout::Answer.duration();
        assert_eq!(
            kept_within(directory.path(), ("office.example.com", TARGET), bound),
            provider_holds_target()
        );
        keep(directory.path(), "198.51.100.7\n");
        let at = directory.path().to_path_buf();
        let claim = Task::current();
        // The keeper keeps the next records once the claim waits for the
        // record's write -- asleep in its loop's wait, the record of another
        // address read -- so that they come while it waits.
        let keeper = std::thread::spawn(move || {
            let waiting = "epoll_pwait2"
                .parse()
                .expect("a call of the kernel's table");
            assert!(claim.asleep_in(waiting, Timeout::Answer), "the claim waits");
            keep(&at, "198.51.100.8\n");
            keep(&at, "203.0.113.10\n");
        });
        let began = Instant::now();
        assert_eq!(
            kept_within(directory.path(), ("office.example.com", TARGET), bound),
            provider_holds_target()
        );
        assert!(began.elapsed() < bound, "woken by the record's write");
        keeper.join().expect("kept");
    }

    /// Boundary of the wait: a record of another address, or none, is
    /// waited for to the bound and said with what the provider holds; a
    /// claim of another domain is said at once.
    #[test]
    fn a_record_never_kept_is_said_at_the_bound_with_what_is_held() {
        let directory = provider();
        let short = Duration::from_millis(50);
        let began = Instant::now();
        assert_eq!(
            kept_within(directory.path(), ("office.example.com", TARGET), short),
            Answer::Failed(
                "the provider was never told where office.example.com is; the machine is at \
                 203.0.113.10"
                    .to_owned()
            )
        );
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        keep(directory.path(), "198.51.100.7\n198.51.100.8\n");
        assert_eq!(
            kept_within(directory.path(), ("office.example.com", TARGET), short),
            Answer::Failed(
                "the provider holds office.example.com at 198.51.100.7, 198.51.100.8, and the \
                 machine is at 203.0.113.10"
                    .to_owned()
            )
        );
        assert_eq!(
            kept_within(directory.path(), ("home.example.com", TARGET), short),
            Answer::Failed(
                "the provider keeps office.example.com, and the claim is of home.example.com"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_provider_is_its_zone_server_or_its_https_each_holding_its_tls_itself() {
        let told = |kind| {
            super::provider_server(
                (Ipv4Addr::new(198, 19, 0, 7), 443),
                "/usr/bin/atomos-testd",
                std::path::Path::new("/run/p"),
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
                "198.19.0.7:443",
                "/run/p",
                "address"
            ]
        );
    }
}
