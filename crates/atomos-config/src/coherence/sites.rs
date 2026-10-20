// SPDX-License-Identifier: Apache-2.0

//! Sites (Q-161): a service on a port is `<name>.<domain>` on 443, served by
//! Caddy, which proxies to the port on the loopback. So a site needs the
//! instance's domain and a name that is one label of it; `proxied` says how a
//! port is reached and means nothing without one; and every site shares port
//! 443, which the firewall opens wherever any site may be reached -- so Caddy
//! keeps each site to its own networks by its clients' addresses, which it can
//! only do where the machine knows them.

use super::Anchor;
use crate::error::{ConfigError, Contradiction};
use crate::schema::networks::subnet;
use crate::schema::{Config, Service, at as location};

/// The longest name one label of a DNS name may be (RFC 1035).
const LABEL: usize = 63;

/// Every check about sites.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    proxied_says_how_a_port_is_reached(path, config)?;
    a_site_has_a_domain(path, config)?;
    a_site_s_name_is_one_label(path, config)?;
    sites_tell_their_networks_apart(path, config)
}

/// `proxied` decides how a port is reached, and a service without one has
/// nothing to decide it of.
fn proxied_says_how_a_port_is_reached(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some((service, proxied)) = config.services.iter().find_map(|service| {
        service
            .proxied
            .as_ref()
            .filter(|_| service.port.is_none())
            .map(|proxied| (service, proxied))
    }) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} says how its port is reached, and it has no port",
            service.name.value
        ),
        primary: Anchor {
            location: location(proxied),
            field: "services.proxied".to_owned(),
            note: "decides whether the port is served by Caddy or opened as it is".to_owned(),
        },
        related: Vec::new(),
        remedy: "take `proxied` out, or write the port it is about".to_owned(),
    }
    .at())
}

/// A site is a name under the instance's domain, and without the domain it
/// has none.
fn a_site_has_a_domain(path: &str, config: &Config) -> Result<(), ConfigError> {
    if config.domain.is_some() {
        return Ok(());
    }
    let Some((service, port)) = first_site(config) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is on a port, which makes it a site served as {}.<domain>, and no domain is \
             written",
            service.name.value, service.name.value
        ),
        primary: Anchor {
            location: location(port),
            field: "services.port".to_owned(),
            note: "served by Caddy on 443 under the instance's domain (Q-161)".to_owned(),
        },
        related: Vec::new(),
        remedy: "write `domain:`, the instance's one name, inside and out -- or `proxied: \
                 false` beside the port, for a service that does not speak HTTP"
            .to_owned(),
    }
    .at())
}

/// The site's name is the service's, one label of the name it is served as.
fn a_site_s_name_is_one_label(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(service) = config
        .services
        .iter()
        .find(|service| service.site() && service.name.value.len() > LABEL)
    else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is a site, and its name is {} characters, which no label of a DNS name may be",
            service.name.value,
            service.name.value.len()
        ),
        primary: Anchor {
            location: location(&service.name),
            field: "services.name".to_owned(),
            note: format!("served as {}.<domain>", service.name.value),
        },
        related: Vec::new(),
        remedy: format!("a name of at most {LABEL} characters (RFC 1035)"),
    }
    .at())
}

/// Every site is on port 443, which is open wherever one may be reached: a
/// site is kept from a network that reaches another by its clients'
/// addresses there, which Caddy refuses. A network whose addresses the
/// machine does not know -- handed out by somebody else's DHCP server, or by
/// a provider -- cannot be told apart that way.
fn sites_tell_their_networks_apart(path: &str, config: &Config) -> Result<(), ConfigError> {
    let sites: Vec<&Service> = config
        .services
        .iter()
        .filter(|service| service.site())
        .collect();
    for site in &sites {
        for other in &sites {
            for reaching in &other.reachable_from {
                let kept_from = !site
                    .reachable_from
                    .iter()
                    .any(|own| own.value == reaching.value);
                let unknown = config
                    .networks
                    .iter()
                    .find(|network| network.name.value == reaching.value)
                    .is_some_and(|network| subnet(&network.address.value).is_none());
                if !(kept_from && unknown) {
                    continue;
                }
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "{:?} may not be reached from {:?}, which reaches {:?} on port 443 -- \
                         and the addresses on {:?} are somebody else's to hand out, so Caddy \
                         cannot tell its clients from the ones {:?} is for",
                        site.name.value,
                        reaching.value,
                        other.name.value,
                        reaching.value,
                        site.name.value
                    ),
                    primary: Anchor {
                        location: location(reaching),
                        field: "services.reachable_from".to_owned(),
                        note: format!(
                            "opens 443 on {:?} for {:?}",
                            reaching.value, other.name.value
                        ),
                    },
                    related: vec![Anchor {
                        location: site
                            .port
                            .as_ref()
                            .map_or_else(|| location(&site.name), location),
                        field: "services.port".to_owned(),
                        note: format!("{:?} is served on 443 too", site.name.value),
                    }],
                    remedy: format!(
                        "let both sites be reached from the same networks, or give {:?} an \
                         address of this machine's own, whose network Caddy then knows",
                        reaching.value
                    ),
                }
                .at());
            }
        }
    }
    Ok(())
}

/// The first site, and the port that makes it one.
fn first_site(config: &Config) -> Option<(&Service, &crate::schema::Spanned<u16>)> {
    config.services.iter().find_map(|service| {
        service
            .port
            .as_ref()
            .filter(|_| service.site())
            .map(|port| (service, port))
    })
}
