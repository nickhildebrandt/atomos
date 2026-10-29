// SPDX-License-Identifier: Apache-2.0

//! Sites (Q-161): a service on a port is `<name>.<domain>` on 443, served by
//! Caddy, which proxies to the port on the loopback. So a site needs the
//! instance's domain and a name that is one label of it; `proxied` says how a
//! port is reached and means nothing without one; and every site shares port
//! 443, which the firewall opens wherever any site may be reached -- so Caddy
//! keeps each site to its own networks by its clients' addresses, which it can
//! only do where the machine knows them. A certificate is a site's, and one
//! every browser trusts comes by a challenge from the internet. So are the
//! certificates its clients show (Q-180), which an app under `apps` issues.

use super::Anchor;
use crate::error::{ConfigError, Contradiction};
use crate::schema::networks::subnet;
use crate::schema::{Config, Served, at as location};

/// Every check about sites.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    proxied_says_how_a_port_is_reached(path, config)?;
    a_certificate_is_a_site_s(path, config)?;
    clients_show_a_site_a_certificate(path, config)?;
    an_app_issues_what_clients_show(path, config)?;
    a_site_has_a_domain(path, config)?;
    a_public_certificate_is_asked_for_from_the_internet(path, config)?;
    a_public_certificate_is_asked_for_by_an_address(path, config)?;
    sites_tell_their_networks_apart(path, config)
}

/// `proxied` decides how a port is reached, and a service without one has
/// nothing to decide it of.
fn proxied_says_how_a_port_is_reached(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some((service, proxied)) = config.served().into_iter().find_map(|service| {
        service
            .proxied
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
            field: service.field("proxied"),
            note: "decides whether the port is served by Caddy or opened as it is".to_owned(),
        },
        related: Vec::new(),
        remedy: "take `proxied` out, or write the port it is about".to_owned(),
    }
    .at())
}

/// Caddy serves a site with its certificate; a service whose port is opened as
/// it is answers with whatever it has itself.
fn a_certificate_is_a_site_s(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some((service, certificate)) = config.served().into_iter().find_map(|service| {
        service
            .certificate
            .filter(|_| !service.site())
            .map(|certificate| (service, certificate))
    }) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} says whose certificate it is served with, and it is no site",
            service.name.value
        ),
        primary: Anchor {
            location: location(certificate),
            field: service.field("certificate"),
            note: "decides the certificate Caddy serves a site with".to_owned(),
        },
        related: Vec::new(),
        remedy: "take `certificate` out: a service on its own port, or on none, is served by \
                 nobody of atomos's, and a certificate Caddy obtains for it is a step of the \
                 plan not built yet"
            .to_owned(),
    }
    .at())
}

/// Caddy asks a site's clients for a certificate as it serves the site; a
/// service whose port is opened as it is asks nobody for anything.
fn clients_show_a_site_a_certificate(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some((service, clients)) = config.served().into_iter().find_map(|service| {
        service
            .clients
            .filter(|_| !service.site())
            .map(|clients| (service, clients))
    }) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} says whose certificates its clients show, and it is no site",
            service.name.value
        ),
        primary: Anchor {
            location: location(clients),
            field: service.field("clients"),
            note: "asked of a site's clients by Caddy, which serves it".to_owned(),
        },
        related: Vec::new(),
        remedy: "take `clients` out, or serve the service as a site: a port, without \
                 `proxied: false`"
            .to_owned(),
    }
    .at())
}

/// The intermediate a site's clients' certificates are checked against is
/// the one an app issues them with (Q-181), and only an app is given a key.
fn an_app_issues_what_clients_show(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some((service, clients)) = config.served().into_iter().find_map(|service| {
        service
            .clients
            .filter(|clients| {
                !config
                    .apps
                    .iter()
                    .any(|app| app.name.value == clients.value)
            })
            .map(|clients| (service, clients))
    }) else {
        return Ok(());
    };
    let apps: Vec<&str> = config
        .apps
        .iter()
        .map(|app| app.name.value.as_str())
        .collect();
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?}'s clients are to show certificates {:?} issues, and no app is called that",
            service.name.value, clients.value
        ),
        primary: Anchor {
            location: location(clients),
            field: service.field("clients"),
            note: "the app given the client intermediate's key, to issue them with".to_owned(),
        },
        related: Vec::new(),
        remedy: if apps.is_empty() {
            "name an app under `apps`, which issues the certificates -- the site's own, where \
             it is one: no app is declared"
                .to_owned()
        } else {
            format!(
                "name one of the apps under `apps`, which issues the certificates: {}",
                apps.join(", ")
            )
        },
    }
    .at())
}

/// Let's Encrypt asks for the site's name from the internet, and a machine
/// with no public network is not on it.
fn a_public_certificate_is_asked_for_from_the_internet(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    if config.public_network().is_some() {
        return Ok(());
    }
    let Some((service, certificate)) = config.served().into_iter().find_map(|service| {
        service
            .certificate
            .filter(|certificate| certificate.value == crate::schema::Certificate::Public)
            .map(|certificate| (service, certificate))
    }) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is to have a certificate every browser trusts, and no network is the public \
             one Let's Encrypt asks for it from",
            service.name.value
        ),
        primary: Anchor {
            location: location(certificate),
            field: service.field("certificate"),
            note: "asked for by ACME, the challenge answered from the internet".to_owned(),
        },
        related: Vec::new(),
        remedy: "mark the network the public address comes from `public: true`, or take \
                 `certificate: public` out for the internal CA's"
            .to_owned(),
    }
    .at())
}

/// A certificate every browser trusts is asked for under an address (Q-247),
/// which Let's Encrypt and `ZeroSSL` are told, and `ZeroSSL` makes no account
/// without -- and an address is for such a certificate and nothing else
/// (§11b).
fn a_public_certificate_is_asked_for_by_an_address(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    let public = config.served().into_iter().find_map(|service| {
        service
            .certificate
            .filter(|certificate| certificate.value == crate::schema::Certificate::Public)
            .map(|certificate| (service, certificate))
    });
    match (public, &config.acme) {
        (Some(_), Some(_)) | (None, None) => Ok(()),
        (Some((service, certificate)), None) => Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} is to have a certificate every browser trusts, and nothing says the \
                 address it is asked for under",
                service.name.value
            ),
            primary: Anchor {
                location: location(certificate),
                field: service.field("certificate"),
                note: "asked of Let's Encrypt, and of ZeroSSL where it does not issue".to_owned(),
            },
            related: Vec::new(),
            remedy: "add `acme: { email: <address> }`: what Let's Encrypt and ZeroSSL are told \
                     for the account the machine asks them with, which ZeroSSL makes none \
                     without"
                .to_owned(),
        }
        .at()),
        (None, Some(acme)) => Err(Contradiction {
            path: path.to_owned(),
            problem: "an address is given for certificates every browser trusts, and no site \
                      asks for one"
                .to_owned(),
            primary: Anchor {
                location: location(&acme.value.email),
                field: "acme.email".to_owned(),
                note: "told nobody".to_owned(),
            },
            related: Vec::new(),
            remedy: "take the block out, or give a site `certificate: public`".to_owned(),
        }
        .at()),
    }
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
            field: service.field("port"),
            note: "served by Caddy on 443 under the instance's domain (Q-161)".to_owned(),
        },
        related: Vec::new(),
        remedy: "write `domain:`, the instance's one name, inside and out -- or `proxied: \
                 false` beside the port, for a service that does not speak HTTP"
            .to_owned(),
    }
    .at())
}

/// Every site is on port 443, which is open wherever one may be reached: a
/// site is kept from a network that reaches another by its clients'
/// addresses there, which Caddy refuses -- or, where the internet reaches
/// another and not it, by letting in its own networks' addresses alone. A
/// network whose addresses the machine does not know -- handed out by
/// somebody else's DHCP server, or by a provider -- cannot be told apart
/// either way.
fn sites_tell_their_networks_apart(path: &str, config: &Config) -> Result<(), ConfigError> {
    let public = config
        .public_network()
        .map(|network| network.name.value.as_str());
    let unknown = |name: &str| {
        config
            .networks
            .iter()
            .find(|network| network.name.value == name)
            .is_some_and(|network| subnet(&network.address.value).is_none())
    };
    let sites: Vec<Served<'_>> = config.served().into_iter().filter(Served::site).collect();
    for site in &sites {
        let own = config.reaching(site);
        // Kept from the internet, a site lets its own networks in by their
        // ranges, which keeps out every other network too; kept from
        // networks of the machine's alone, it refuses theirs.
        let shut_out = sites.iter().any(|opener| {
            openings(config, opener)
                .iter()
                .any(|(network, _)| Some(*network) == public && !own.contains(network))
        });
        for opener in &sites {
            for (network, opened) in openings(config, opener) {
                if own.contains(&network) {
                    continue;
                }
                let from_the_internet = Some(network) == public;
                if shut_out != from_the_internet {
                    continue;
                }
                let blind = if from_the_internet {
                    own.iter().copied().find(|own| unknown(own))
                } else {
                    Some(network).filter(|network| unknown(network))
                };
                let Some(blind) = blind else {
                    continue;
                };
                let problem = if from_the_internet {
                    format!(
                        "{:?} may not be reached from the internet, which reaches {:?} on port \
                         443 -- and the addresses on {blind:?}, which reaches {:?}, are \
                         somebody else's to hand out, so Caddy cannot tell its clients from the \
                         internet's",
                        site.name.value, opener.name.value, site.name.value
                    )
                } else {
                    format!(
                        "{:?} may not be reached from {blind:?}, which reaches {:?} on port 443 \
                         -- and the addresses on {blind:?} are somebody else's to hand out, so \
                         Caddy cannot tell its clients from the ones {:?} is for",
                        site.name.value, opener.name.value, site.name.value
                    )
                };
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem,
                    primary: opened,
                    related: vec![Anchor {
                        location: site.port.map_or_else(|| location(site.name), location),
                        field: site.field("port"),
                        note: format!("{:?} is served on 443 too", site.name.value),
                    }],
                    remedy: format!(
                        "let both sites be reached from the same networks, or give {blind:?} an \
                         address of this machine's own, whose network Caddy then knows"
                    ),
                }
                .at());
            }
        }
    }
    Ok(())
}

/// The networks `site` opens 443 on, each with the line that does: its
/// `reachable_from`, and the public network where the exposure block names
/// it.
fn openings<'a>(config: &'a Config, site: &Served<'a>) -> Vec<(&'a str, Anchor)> {
    let mut out: Vec<(&str, Anchor)> = site
        .reachable_from
        .iter()
        .map(|network| {
            (
                network.value.as_str(),
                Anchor {
                    location: location(network),
                    field: site.field("reachable_from"),
                    note: format!("opens 443 on {:?} for {:?}", network.value, site.name.value),
                },
            )
        })
        .collect();
    if let Some((public, exposed)) = config.public_network().zip(config.exposed(site)) {
        out.push((
            public.name.value.as_str(),
            Anchor {
                location: location(exposed),
                field: site.exposure_field(),
                note: format!("opens 443 on the public network for {:?}", site.name.value),
            },
        ));
    }
    out
}

/// The first site, and the port that makes it one.
fn first_site(config: &Config) -> Option<(Served<'_>, &crate::schema::Spanned<u16>)> {
    config.served().into_iter().find_map(|service| {
        service
            .port
            .filter(|_| service.site())
            .map(|port| (service, port))
    })
}
