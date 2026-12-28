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
use super::{KEEPING, Prober, RUN, run};
use crate::answer::{Answer, start, value};

impl Prober {
    /// The provider the machine keeps its domain with (Q-135), on the side of
    /// the way out -- the machine's way to the internet -- at each
    /// host it is asked at, by the address the world's zone gives the name:
    /// dyndns2's update and the address `address_from` asks for over HTTPS,
    /// socat holding the TLS with the certificate the world's clock is
    /// served with, this daemon answering behind it; the zone's primary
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
        std::fs::create_dir_all(&directory).map_err(|error| atomos_error::said(&error))?;
        run(&["chmod", "0700", &directory.to_string_lossy()])?;
        let written = |name: &str, contents: &str| {
            let path = directory.join(name);
            std::fs::write(&path, contents)
                .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))?;
            run(&["chmod", "0600", &path.to_string_lossy()]).map(|_| path)
        };
        written(crate::provider::TERMS, handed)?;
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
        let (certificate, key) = certified_apart(&directory, certified, "the world's provider")?;
        for (address, port, update, asked) in places {
            on_the_loopback(&namespace, address)?;
            let argv: Vec<String> = if update && rfc2136 {
                vec![
                    myself.clone(),
                    "serve-update".to_owned(),
                    format!("{address}:{port}"),
                    directory.to_string_lossy().into_owned(),
                ]
            } else {
                vec![
                    "socat".to_owned(),
                    format!(
                        "OPENSSL-LISTEN:{port},bind={address},reuseaddr,fork,cert={},key={},\
                         verify=0",
                        certificate.display(),
                        key.display()
                    ),
                    format!(
                        "EXEC:{myself} serve-provider {}{}",
                        directory.display(),
                        if asked { " address" } else { "" }
                    ),
                ]
            };
            let mut within = vec!["ip", "netns", "exec", &namespace];
            within.extend(argv.iter().map(String::as_str));
            self.running.push(start(&within)?);
        }
        self.provided = Ok((directory, target));
        Ok(())
    }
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
/// ([`crate::provider::RECORD`]), which inotify(7) tells as `IN_MOVED_TO`,
/// or one written in place, `IN_CLOSE_WRITE` -- the directory watched
/// before the first read, so that no write between the read and the wait
/// goes untold.
fn kept_within(directory: &Path, (domain, target): (&str, Ipv4Addr), keeping: Duration) -> Answer {
    use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};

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
    let watched = inotify::init(CreateFlags::NONBLOCK).and_then(|told| {
        inotify::add_watch(
            &told,
            directory,
            WatchFlags::MOVED_TO | WatchFlags::CLOSE_WRITE,
        )
        .map(|_| told)
    });
    let told = match watched {
        Ok(told) => told,
        Err(error) => {
            return Answer::Failed(crate::answer::failed(format_args!(
                "{} was not watched for the provider's record",
                directory.display()
            ))(error));
        }
    };
    let mut events = [0_u8; 4096];
    loop {
        // What was told so far is read away before the record is read: a
        // write after this is in the read, or told to the wait below.
        while atomos_syscall::io::read(&told, &mut events).is_ok_and(|read| read > 0) {}
        let held = crate::provider::record(directory);
        if held == [target] {
            return Answer::Ok(value(format!("the provider holds {domain} at {target}")));
        }
        let written = atomos_syscall::event::poll_until(
            &mut [atomos_syscall::event::PollFd::new(
                &told,
                atomos_syscall::event::PollFlags::IN,
            )],
            Some(deadline),
        );
        match written {
            Ok(0) => {
                return Answer::Failed(if held.is_empty() {
                    format!(
                        "the provider was never told where {domain} is; the machine is at {target}"
                    )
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
            Ok(_) => {}
            Err(error) => {
                return Answer::Failed(crate::answer::failed(
                    "the provider's record was not waited for",
                )(error));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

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

    /// State transition, oracle inotify(7): a record kept already holds at
    /// once, and one the provider moves in while the claim waits wakes the
    /// wait, long before its bound -- through a first record of another
    /// address, which is read and waited past.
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
        let (tell, told) = std::sync::mpsc::channel::<()>();
        // The keeper keeps the next records once the claim has read the
        // record of another address -- its read closed, which inotify tells
        // the keeper -- so that the claim is waiting, or about to, when they
        // come.
        let keeper = std::thread::spawn(move || {
            use atomos_syscall::event::{PollFd, PollFlags, poll_until};
            use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};

            let read = inotify::init(CreateFlags::empty()).expect("a watch");
            inotify::add_watch(
                &read,
                at.join(crate::provider::RECORD),
                WatchFlags::CLOSE_NOWRITE,
            )
            .expect("the record watched");
            tell.send(()).expect("watching");
            let deadline = Instant::now() + Timeout::Answer.duration();
            assert_eq!(
                poll_until(&mut [PollFd::new(&read, PollFlags::IN)], Some(deadline)),
                Ok(1),
                "the record read"
            );
            keep(&at, "198.51.100.8\n");
            keep(&at, "203.0.113.10\n");
        });
        told.recv().expect("the keeper watches");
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
}
