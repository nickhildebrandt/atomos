// SPDX-License-Identifier: Apache-2.0

//! A port is one listener's: a service's against another's, and against what
//! the machine itself answers on -- SSH on 22, the resolver on 53 where it
//! serves a network, Caddy on 443 and 80 where there are sites (Q-161). The
//! second listener on a port does not start, and says so in the journal at
//! boot, which is the first place nobody looks.

use super::Anchor;
use crate::error::{ConfigError, Contradiction};
use crate::schema::networks::Role;
use crate::schema::{App, Config, at as location};

/// SSH's port, which is not a field (§20).
pub(super) const SSH: u16 = 22;

/// The resolver's, on every network the machine serves.
pub(super) const DNS: u16 = 53;

/// Caddy's: the sites, and the redirect to them -- and, the second, the
/// challenge of a certificate every browser trusts.
pub(super) const SITES: [u16; 2] = [443, 80];

/// Every check about ports.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    for (index, service) in config.apps.iter().enumerate() {
        let Some(port) = &service.port else {
            continue;
        };
        let Some((holder, by)) = held(config, &config.apps[..index], service, port.value) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} listens on {}, which {by}",
                service.name.value, port.value
            ),
            primary: Anchor {
                location: location(port),
                field: "apps.port".to_owned(),
                note: format!("{:?} listens here", service.name.value),
            },
            related: holder.into_iter().collect(),
            remedy: format!(
                "another port for {:?}: of two listeners on one port, the second does not start",
                service.name.value
            ),
        }
        .at());
    }
    Ok(())
}

/// What answers on `port` before `service` would, where something does: the
/// line that says so, and who it is.
fn held(
    config: &Config,
    before: &[App],
    service: &App,
    port: u16,
) -> Option<(Option<Anchor>, String)> {
    if let Some(other) = before.iter().find(|other| {
        other
            .port
            .as_ref()
            .is_some_and(|theirs| theirs.value == port)
    }) {
        return Some((
            other.port.as_ref().map(|theirs| Anchor {
                location: location(theirs),
                field: "apps.port".to_owned(),
                note: format!("{:?} listens here first", other.name.value),
            }),
            format!("{:?} listens on too", other.name.value),
        ));
    }
    if port == SSH
        && let Some(ssh) = &config.ssh
    {
        return Some((
            Some(Anchor {
                location: location(&ssh.reachable_from),
                field: "ssh.reachable_from".to_owned(),
                note: format!("SSH answers on {SSH}"),
            }),
            "SSH answers on".to_owned(),
        ));
    }
    if port == DNS
        && let Some(served) = config
            .networks
            .iter()
            .find(|network| network.role.value == Role::Provider)
    {
        return Some((
            Some(Anchor {
                location: location(&served.role),
                field: "networks.role".to_owned(),
                note: format!(
                    "this machine answers for names on {:?}, on {DNS}",
                    served.name.value
                ),
            }),
            "the machine's resolver answers on".to_owned(),
        ));
    }
    if SITES.contains(&port) {
        let mut sites = config.apps.iter().filter(|other| other.site());
        if let Some(first) = sites.next() {
            // A site on 443 itself is proxied to by Caddy on the port Caddy
            // holds: there is no other line to point at.
            let other = if std::ptr::eq(first, service) {
                sites.next()
            } else {
                Some(first)
            };
            return Some((
                other.and_then(|site| {
                    site.port.as_ref().map(|theirs| Anchor {
                        location: location(theirs),
                        field: "apps.port".to_owned(),
                        note: format!("makes {:?} a site, served by Caddy", site.name.value),
                    })
                }),
                "Caddy holds for the sites".to_owned(),
            ));
        }
    }
    None
}
