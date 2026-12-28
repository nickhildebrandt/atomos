// SPDX-License-Identifier: Apache-2.0

//! The provider the machine keeps its domain with (Q-135), which the prober
//! stands for on the side of its way out, and what it holds.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_dns::name::Name;

use super::world::{certified_apart, on_the_loopback, the_world_s_zone, where_the_world_has};
use super::{KEEPING, Prober, RUN, run};
use crate::answer::{Answer, start};

impl Prober {
    /// The provider the machine keeps its domain with (Q-135), on the side of
    /// the way out -- the machine's way to the internet -- at each
    /// host it is asked at, by the address the world's zone gives the name:
    /// dyndns2's update and the address `address_from` asks for over HTTPS,
    /// socat holding the TLS with the certificate the world's clock is
    /// served with, this daemon answering behind it; the zone's primary
    /// server for an RFC 2136 update, this daemon again, holding DNS over
    /// TLS (RFC 7858) under the same certificate, which it reads beside the
    /// terms. What it was told is
    /// kept in its directory, which the claim that the record is kept asks.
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
        for (address, port, update, asked) in places {
            on_the_loopback(&namespace, address)?;
            let (certificate, key) =
                certified_apart(&directory, certified, "the world's provider")?;
            let argv = serving(
                &myself,
                ((address, port), &directory),
                (update && rfc2136, asked),
                (&certificate, &key),
            );
            let mut within = vec!["ip", "netns", "exec", &namespace];
            within.extend(argv.iter().map(String::as_str));
            self.running.push(start(&within)?);
        }
        self.provided = Ok((directory, target));
        Ok(())
    }
}

/// What serves the provider in `directory` at `address` and `port`: the
/// daemon at `myself` itself, `serve-update`, where it takes its updates by
/// DNS (`rfc2136`); else socat holding the TLS with `certificate` and its
/// `key`, each request handed to the daemon as `serve-provider` -- with
/// `--address` where it says where a machine asks from (`asked`).
fn serving(
    myself: &str,
    ((address, port), directory): ((Ipv4Addr, u16), &Path),
    (rfc2136, asked): (bool, bool),
    (certificate, key): (&Path, &Path),
) -> Vec<String> {
    if rfc2136 {
        vec![
            myself.to_owned(),
            "serve-update".to_owned(),
            format!("{address}:{port}"),
            directory.to_string_lossy().into_owned(),
        ]
    } else {
        vec![
            "socat".to_owned(),
            format!(
                "OPENSSL-LISTEN:{port},bind={address},reuseaddr,fork,cert={},key={},verify=0",
                certificate.display(),
                key.display()
            ),
            format!(
                "EXEC:{myself} serve-provider{} {}",
                if asked { " --address" } else { "" },
                directory.display()
            ),
        ]
    }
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
            return Answer::Ok;
        }
        if started.elapsed() >= KEEPING {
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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the provider's record of the domain; the event would be the \
                      record file's write, which inotify(7) reports"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::Path;

    use crate::program::tests::reached;

    /// Verifies: REQ-ARG-17. Technique: partition -- the zone's server, and
    /// socat's request each way: with `--address` and without. Oracle:
    /// specification (the daemon's tree reads each as the command meant;
    /// socat's `EXEC` splits its command at spaces).
    #[test]
    fn each_server_of_the_provider_is_started_as_the_daemon_s_tree_reads_it() {
        let at = (Ipv4Addr::new(203, 0, 113, 53), 853);
        let files = (Path::new("/run/c.pem"), Path::new("/run/k.pem"));
        let update = super::serving("/testd", (at, Path::new("/run/p")), (true, false), files);
        assert_eq!(reached(&update, "/testd"), ["serve-update"]);
        for asked in [false, true] {
            let argv = super::serving("/testd", (at, Path::new("/run/p")), (false, asked), files);
            let executed = argv[2].strip_prefix("EXEC:").expect("socat's EXEC");
            let words: Vec<&str> = executed.split(' ').collect();
            assert_eq!(reached(&words, "/testd"), ["serve-provider"]);
            assert_eq!(words.contains(&"--address"), asked, "{executed}");
        }
    }
}
