// SPDX-License-Identifier: Apache-2.0

//! What follows from a configuration.
//!
//! Much of what a machine is follows from its configuration without being
//! written in it: a machine that serves a network asks its own resolver and
//! forwards packets; a machine with a pool remembers its first boot and one
//! without is stateless. Deriving these is right — a field for each would be
//! a field for contradicting the rest of the file — and a derivation nobody sees
//! is the silent behaviour §6a forbids. So **every consequence, and where
//! atomos's standard applies, is printed when a machine is built**, and this is
//! the one function both commands print from: a decision that is not here is
//! not derived here. A choice is never among them: it is written in the files,
//! where it applies (Q-518, decision 0100), and nothing here fills one in.
//!
//! Each one says what was decided and what it was decided from, in the words a
//! person reading a build log would want.

use std::fmt::Write as _;

use crate::schema::dns::{Forwarding, Resolution};
use crate::schema::networks::{Addressing, Role, Served};
use crate::schema::{Config, Target};

/// One decision the configuration implies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What was decided about: `resolver`, `forwarding`, `first boot`.
    pub about: &'static str,
    /// The answer.
    pub decided: String,
    /// What it follows from, as a reader would want to check it.
    pub because: String,
}

/// Every decision this configuration implies, in a settled order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Decision> {
    let mut out = vec![host_name(config), timezone(config)];
    out.extend(plane(config));
    out.extend(resolver_and_forwarding(config));
    out.extend(upstream(config));
    out.extend(threats(config));
    out.extend(reputation(config));
    out.push(persistence(config));
    out.extend(state(config));
    out.extend(filesystem(config));
    out.extend(boot_set(config));
    out.extend(redundancy(config));
    out.push(journal(config));
    out.push(detail(config));
    out.extend(memory(config));
    out.push(proprietary(config));
    out.extend(addresses_from_names(config));
    out.extend(addresses_derived(config));
    out.extend(way_out(config));
    out.extend(neighbours(config));
    out.extend(trust(config));
    out.extend(authorities(config));
    out.extend(ways_out(config));
    out.extend(exposure(config));
    out.extend(crossing(config));
    out.extend(filtering(config));
    out.extend(ingress(config));
    out.extend(services(config));
    out.extend(backed_up(config));
    out.extend(velocity_brake(config));
    out.extend(cluster(config));
    out.push(output(config));
    out.extend(wireless_country(config));
    out.extend(replaced_by_a_copy(config));
    out.extend(applications(config));
    out
}

/// The applications a desktop session takes (roadmap M22.298): which, and
/// what came with each, never chosen -- the programs each needs; and each
/// media type no application of the atomos Desktop on the image opens where
/// one left out would, named with it (a project's own `packages` may still
/// bring one that does) (the owner, 2026-12-22: what one thing needs
/// is said, never silently added or silently missing).
fn applications(config: &Config) -> Option<Decision> {
    let desktop = &config.desktop.as_ref()?.value;
    let chosen = desktop.chosen();
    let taken = atomos_programs::desktop_of(chosen.iter().copied());
    let session = atomos_programs::desktop_of([]);
    let named: Vec<String> = chosen
        .iter()
        .map(|program| crate::schema::desktop::name(program))
        .collect();
    let brought: Vec<String> = chosen
        .iter()
        .filter_map(|app| {
            let needs: Vec<&str> = atomos_programs::closure([*app])
                .into_iter()
                .filter(|program| program.name != app.name && !session.contains(program))
                .map(|program| program.name)
                .collect();
            (!needs.is_empty()).then(|| {
                format!(
                    "{}: {}",
                    crate::schema::desktop::name(app),
                    needs.join(" and ")
                )
            })
        })
        .collect();
    let decided = match (named.is_empty(), brought.is_empty()) {
        (true, _) => "none: the session alone, with the Settings".to_owned(),
        (false, true) => named.join(", "),
        (false, false) => format!(
            "{}, and with them what they need: {}",
            named.join(", "),
            brought.join("; ")
        ),
    };
    let mut because = match (&desktop.applications, &desktop.without) {
        (Some(_), _) => "`applications` names them, and no other comes".to_owned(),
        (None, Some(_)) => {
            "every application of the atomos Desktop but those `without` names, and one atomos \
             adds later too"
                .to_owned()
        }
        (None, None) => "the block writes neither `applications` nor `without`: every application \
                         of the atomos Desktop, its utilities whole, and one atomos adds later too"
            .to_owned(),
    };
    for left in atomos_programs::applications()
        .into_iter()
        .filter(|program| !taken.contains(program))
    {
        let unopened: Vec<&str> = left
            .opens
            .iter()
            .copied()
            .filter(|media_type| {
                !taken
                    .iter()
                    .any(|program| program.opens.contains(media_type))
            })
            .collect();
        if !unopened.is_empty() {
            let _ = write!(
                because,
                "; no application of the atomos Desktop here opens {}, which {} opens, left out",
                unopened.join(", "),
                crate::schema::desktop::name(left)
            );
        }
    }
    Some(Decision {
        about: "applications",
        decided,
        because,
    })
}

/// Where the XDP ingress program is attached and what it does there, and
/// each network of Ethernet's frames it is not attached for
/// ([`crate::ingress::rule`], decision 0086), on a machine with such a
/// network.
fn ingress(config: &Config) -> Option<Decision> {
    let attachments = crate::ingress::attachments(config);
    let left: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| crate::ingress::rule(config, network) == crate::ingress::Rule::Unguarded)
        .map(|network| network.name.value.as_str())
        .collect();
    if attachments.is_empty() && left.is_empty() {
        return None;
    }
    let each: Vec<String> = attachments
        .iter()
        .map(|attachment| {
            let words: Vec<&str> = attachment
                .protections
                .iter()
                .map(|protection| protection.word())
                .collect();
            format!("{} ({})", attachment.interface, words.join(", "))
        })
        .collect();
    let on = if each.is_empty() {
        "XDP on no network".to_owned()
    } else {
        format!("XDP on {}", each.join(", "))
    };
    let decided = if left.is_empty() {
        on
    } else {
        format!("{on}; none on {}", left.join(", "))
    };
    Some(Decision {
        about: "ingress",
        decided,
        because: "the program runs only where it guards what the ruleset cannot, since \
                  attaching it takes a virtual card's receive offloads: on a network this \
                  machine provides, DHCP limited per client before Kea's packet socket sees a \
                  frame, and broadcast and multicast; on one its DHCP client listens on \
                  untagged, a DHCP message tagged for a VLAN the machine does not carry dropped \
                  before the client's packet socket reads it; and on a VLAN of a port it runs \
                  on. Where it runs, what the ruleset drops anyway is dropped before the stack \
                  (decision 0086)"
            .to_owned(),
    })
}

/// A member of its site's cluster (decision 0148): how it starts, the
/// network its members speak on -- a consequence where they share one, the
/// block's choice where they share several -- and, for an even number of
/// servers, what the last of them adds: nothing to the losses the cluster
/// survives, said for the operator to know, never refused.
fn cluster(config: &Config) -> Vec<Decision> {
    let Some(cluster) = &config.cluster else {
        return Vec::new();
    };
    let count = cluster.members.len();
    let starts = if cluster
        .founder()
        .is_some_and(|founder| config.name.value == founder)
    {
        "founding it where no other member answers and its pool's record says it never did -- \
         whether the cluster was founded is not known to the build, no member's report having \
         reached it"
    } else if cluster.founded {
        "joining whichever member answers, the cluster reported founded"
    } else {
        "joining whichever member answers"
    };
    let mut out = vec![Decision {
        about: "cluster",
        decided: format!(
            "a server of {}'s cluster of {count}, a voter of its etcd, {starts}, on {} at {}",
            cluster.name, cluster.network, cluster.address
        ),
        because: if cluster.network_at.is_some() {
            "the site's `cluster` block names this machine, and the network its members speak \
             on"
            .to_owned()
        } else {
            "the site's `cluster` block names this machine, and every member is on that network \
             at a static address"
                .to_owned()
        },
    }];
    if let Some(note) = crate::project::cluster_adds_nothing(count) {
        out.push(Decision {
            about: "cluster size",
            decided: format!("{count} servers, as the block names them"),
            because: note,
        });
    }
    out.push(match config.pods_resolver() {
        Some(address) => Decision {
            about: "pods' resolver",
            decided: format!("this machine's own, on {} at {address}", cluster.network),
            because: "a pod reaches no address of its member's but that one, and asks what the \
                      member asks, as it asks it (roadmap M5.245)"
                .to_owned(),
        },
        None => Decision {
            about: "pods' resolver",
            decided: "none: its pods ask nobody about names".to_owned(),
            because: "this machine runs no resolver of its own, and a pod is never given one \
                      of another machine's, which it would ask in the clear (roadmap M5.245)"
                .to_owned(),
        },
    });
    out
}

/// The velocity brake a machine that takes updates counts each update by
/// (decision 0097): what it does to the administrators the machine trusts,
/// per administrator, against the project's limits.
fn velocity_brake(config: &Config) -> Option<Decision> {
    use atomos_brake::class::{Class, Executor};
    let published = config.published.as_ref()?;
    let counted: Vec<String> = Class::ALL
        .into_iter()
        .filter(|class| class.counted_by().contains(&Executor::Machine))
        .map(|class| {
            let [actor, project] =
                atomos_brake::limits::Scope::ALL.map(|scope| published.brake.of(class, scope));
            format!(
                "{class} at most {}/h and {}/d by one administrator, {}/h and {}/d by all",
                actor.hour, actor.day, project.hour, project.day
            )
        })
        .collect();
    Some(Decision {
        about: "velocity brake",
        decided: format!(
            "each update counted per administrator and for the project by what it does to what \
             this machine trusts -- {} -- and one past a limit, or wanting four eyes or the \
             recovery key, not written until an approval names every act",
            counted.join(", ")
        ),
        because: if published.brake == atomos_brake::limits::Limits::default() {
            "the machine takes updates, and the project's file writes no brake limits: atomos's \
             standard limits (decision 0097)"
        } else {
            "the machine takes updates, under the project's brake block over atomos's standard \
             limits (decision 0097)"
        }
        .to_owned(),
    })
}

/// Where the project's atomos Management Plane runs, as this machine is to
/// it (Q-511, roadmap M9.56), said on every machine: of a managed project,
/// where; of an image project's, why it has none and what would ask one
/// (D-20261229-2348-3) -- the networks this machine serves and the
/// `WireGuard` accesses it ends named, as they are the reasons a reader
/// expects, an access's peers each written in the project
/// (D-20261231-0202). On a router pair's members, where it runs on one of
/// them, what each is to the other besides: the plane on one member alone,
/// the other serving on where it is lost and the plane then down, never
/// moved by itself (D-20261226-1644, D-20261227-2253). On the plane's
/// machine, where the project's images are built ([`built`]).
fn plane(config: &Config) -> Vec<Decision> {
    use crate::project::plane::{Management, Unmanaged};
    let because =
        "the project's `plane`, the one place a managed project writes (Q-511, Q-621)".to_owned();
    // The pair's other member, where this machine is a pair's member.
    let partner = config.pair.as_ref().map(|pair| pair.partner.as_str());
    let lost = "nothing moves the plane by itself after a failure (D-20261226-1644, \
                D-20261227-2253): it comes back with its member, or by its signed move \
                (Q-511, roadmap M9.58), a person's act";
    match (&config.management, partner) {
        (Management::Image(Unmanaged::Alone), _) => vec![Decision {
            about: "plane",
            decided: "none: a machine of no project".to_owned(),
            because: "its file is read with no project beside it, and a plane is written in a \
                      project's file (Q-511), whatever the machine provides; written into a \
                      project, that project's files decide"
                .to_owned(),
        }],
        (Management::Image(Unmanaged::Untriggered), _) => {
            let served: Vec<&str> = config
                .networks
                .iter()
                .filter(|network| network.role.value == Role::Provider)
                .map(|network| network.name.value.as_str())
                .collect();
            let serving = if served.is_empty() {
                String::new()
            } else {
                format!(
                    "; serving {}, as this machine does, is none (D-20261229-2348-3)",
                    served.join(", ")
                )
            };
            let accesses: Vec<&str> = config
                .wireguard
                .iter()
                .map(|access| access.network.value.as_str())
                .collect();
            let admitting = if accesses.is_empty() {
                String::new()
            } else {
                format!(
                    "; admitting the WireGuard peers of {}, each written in the project, asks \
                     none either (Q-360, D-20261231-0202)",
                    accesses.join(", ")
                )
            };
            vec![Decision {
                about: "plane",
                decided: "none: an image project".to_owned(),
                because: format!(
                    "no machine of the project offers a service of its own or holds its site's \
                     backups, no site link joins two of its machines, no site of it runs a \
                     cluster, and no `plane` is written (Q-511, Q-621){serving}; any one of \
                     these makes the project managed, and `atomos validate` then asks where its \
                     plane runs{admitting}"
                ),
            }]
        }
        (Management::Plane { builds, .. }, None) => std::iter::once(Decision {
            about: "plane",
            decided: "the project's Management Plane runs here, whole".to_owned(),
            because,
        })
        .chain(built(*builds, None))
        .collect(),
        (Management::Plane { builds, .. }, Some(partner)) => std::iter::once(Decision {
            about: "plane",
            decided: format!(
                "the project's Management Plane runs here, whole, on this member of the pair \
                 alone; {partner}, built from the same file, consumes it and runs none of it"
            ),
            because: format!(
                "{because}, which names this member (Q-622: a router may host it); lost, this \
                 member is not replaced: {partner} serves the pair's networks on by VRRP, its \
                 function never depending on the plane, and the plane is down until it is back \
                 -- {lost}"
            ),
        })
        .chain(built(*builds, Some(partner)))
        .collect(),
        (Management::Consumer { plane }, Some(partner)) if partner == plane => vec![Decision {
            about: "plane",
            decided: format!(
                "the project's Management Plane runs on {plane}, this pair's other member, and \
                 never here: no part of it starts on this member"
            ),
            because: format!(
                "{because}, which names {plane}; where {plane} is lost, this member serves the \
                 pair's networks on by VRRP and the plane is down until {plane} is back -- {lost}"
            ),
        }],
        (Management::Consumer { plane }, _) => vec![Decision {
            about: "plane",
            decided: format!("the project's Management Plane runs on {plane}"),
            because,
        }],
    }
}

/// Where the project's images are built, said on the plane's machine
/// (D-20261229-1147-11: "Images are built in the management"): where no
/// single machine of the project has a pool to build on, by an
/// administrator, which every plane's machine says; and on a member of a
/// router pair, `partner` the other, never there, whose pools are both
/// members' (REQ-PLANE-26), which it says in either case. Nothing on a
/// single machine whose project builds on a pool, the placement's own
/// (Q-472), or where not every machine is read.
fn built(builds: Option<crate::project::plane::Builds>, partner: Option<&str>) -> Option<Decision> {
    use crate::project::plane::Builds;
    let administrator = (builds == Some(Builds::ByAnAdministrator)).then_some(
        "no single machine of the project has a pool to build on, so an administrator builds \
         the project's signed version with the plane's own atomos version and hands it to the \
         plane, which checks the signature and rolls it out in its own order",
    );
    let because = "images are built in the management, and by an administrator only where it \
                   cannot build (D-20261229-1147-11); until the plane's scheduler is built \
                   (roadmap M9.24) the administrator's computer builds every project";
    match (partner, administrator) {
        (None, None) => None,
        (None, Some(administrator)) => Some(Decision {
            about: "builds",
            decided: format!(
                "the project's images are not built in its management: {administrator}"
            ),
            because: because.to_owned(),
        }),
        (Some(partner), administrator) => Some(Decision {
            about: "builds",
            decided: format!(
                "the project's images are never built on this member: {}",
                administrator.unwrap_or(
                    "on the pool of a single machine that holds `builds`, which the files are \
                     asked for once the plane's scheduler is built (roadmap M9.24)"
                )
            ),
            because: format!(
                "a pool of the pair's one file is {partner}'s too, so that `builds` there would \
                 build on both members, and it is refused; {because}"
            ),
        }),
    }
}

/// The machine's host name, which no file writes: its name in the project,
/// and for a class's machine the digits of its machine ID after it (Q-273).
fn host_name(config: &Config) -> Decision {
    let host = config.host_name();
    match config.device_of() {
        Some(class) => Decision {
            about: "host name",
            decided: format!("{class}-<the first eight digits of its machine ID>"),
            because: format!(
                "{class} is a class, `instances: many`: each machine is named at its first boot, \
                 apart from the others"
            ),
        },
        None => Decision {
            about: "host name",
            decided: host.to_owned(),
            because: format!(
                "its name in the project, line {}",
                config.name.defined.line()
            ),
        },
    }
}

/// The machine's clock's zone, which no machine's file writes: its site's.
fn timezone(config: &Config) -> Decision {
    let zone = &config.timezone;
    Decision {
        about: "timezone",
        decided: zone.value.clone(),
        because: format!(
            "its site's `timezone`, line {} of the project file",
            zone.defined.line()
        ),
    }
}

/// Each address no file writes and no name leads to (D8): a provider's, its
/// range's first host; a session's, what the session is given; elsewhere
/// asked of the network's own DHCP server (D5).
fn addresses_derived(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config
        .networks
        .iter()
        .filter(|network| network.address_derived && network.from_the_name.is_none())
        .map(|network| {
            let on = &network.name.value;
            let (decided, because) = if network.dials() {
                (
                    format!("the PPPoE session's on {on}"),
                    "its `pppoe` block dials the session, which is given the address".to_owned(),
                )
            } else if network.address.value == Addressing::Dhcp {
                (
                    format!("asked of {on}'s DHCP server"),
                    "nothing writes one, and the network hands its machines theirs".to_owned(),
                )
            } else {
                (
                    format!("{} on {on}", network.address.value),
                    format!("this machine provides {on}: its range's first host"),
                )
            };
            Decision {
                about: "address",
                decided,
                because,
            }
        })
}

/// The network a machine goes out by, where the project derives it (Q-272):
/// the one network it is on whose provider routes to a way out.
fn way_out(config: &Config) -> Option<Decision> {
    let derived = config
        .from_the_project
        .iter()
        .find(|from| from.field == "networks.internet" && from.written == "machines.name")?;
    let network = config.networks.iter().find(|network| {
        network
            .internet
            .as_ref()
            .is_some_and(|internet| crate::schema::at(internet) == derived.at)
    })?;
    // A static address there is given its router, the provider, with it.
    let router = network
        .gateway
        .as_ref()
        .filter(|gateway| crate::schema::at(gateway) == derived.at)
        .map_or_else(String::new, |gateway| {
            format!(", through its provider at {}", gateway.value)
        });
    Some(Decision {
        about: "way out",
        decided: format!("{}{router}", network.name.value),
        because: format!(
            "the one network {} is on whose provider routes it to the internet",
            config.name.value
        ),
    })
}

/// Where the machine is backed up, or whom it pulls as its site's hub
/// (Q-454): derived from the pool that holds the backups, never written.
fn backed_up(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config.backup.iter().flat_map(|backup| {
        let sent = backup.to.as_ref().map(|hub| Decision {
            about: "backup",
            decided: format!(
                "pulled by {} every {} d, as ZFS raw sends of its encrypted pools; kept there {} d",
                hub.name,
                backup.schedule.days(),
                backup.keep
            ),
            because: format!(
                "{} holds the backups of the machine's site, and reaches it on a network both \
                 are on",
                hub.name
            ),
        });
        let held = backup.holding.as_ref().map(|holding| Decision {
            about: "backup",
            decided: if holding.sources.is_empty() {
                format!(
                    "the pool {} holds the site's backups, and pulls no machine",
                    holding.pool
                )
            } else {
                format!(
                    "the pool {} holds the site's backups, pulled from {}",
                    holding.pool,
                    holding
                        .sources
                        .iter()
                        .map(|source| source.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
            because: "its `holds: [backups]`: every single machine of its site with a pool, and \
                      a vault that opens at boot, is pulled, never a class and never itself"
                .to_owned(),
        });
        sent.into_iter().chain(held)
    })
}

/// What the firewall drops as a threat, and what it narrows to countries
/// (decision 0092): the feeds a machine that forwards for others drops by,
/// the names it never drops when the resolver says none -- or that the
/// project turned it off -- and each service the internet reaches from
/// named countries alone.
fn reputation(config: &Config) -> Vec<Decision> {
    let mut out = Vec::new();
    let blocked = crate::threats::blocking(config);
    if !blocked.is_empty() {
        let feeds: Vec<String> = blocked
            .iter()
            .map(|feed| format!("{} ({})", feed.provider(), feed.terms()))
            .collect();
        out.push(Decision {
            about: "blocked",
            decided: format!(
                "dropped and logged as the feeds list them, to and from every network it \
                 forwards for: {}",
                feeds.join(", ")
            ),
            because: "this machine forwards for others (firewall.routes): a client calling a \
                      botnet's controller or a hijacked netblock at a literal address, which no \
                      resolver sees, is stopped here"
                .to_owned(),
        });
    }
    // The names never refused, where the resolver's decisions do not say
    // them already.
    if !crate::threats::protected(config)
        && let Some(fetched) = crate::threats::fetched(config)
    {
        let names: Vec<&str> = fetched
            .passed
            .iter()
            .map(|passed| passed.name.as_str())
            .collect();
        out.push(Decision {
            about: "exempt",
            decided: names.join(", "),
            because: "what the machine and atomos need themselves -- its domain, the names it \
                      serves and reaches, where it takes its updates and its feeds from, the \
                      hosts atomos's own tools reach -- whatever a feed lists"
                .to_owned(),
        });
    }
    for service in &config.services {
        let countries = crate::threats::countries_of(service);
        if countries.is_empty() {
            continue;
        }
        let exposed = crate::threats::exposed(config, service);
        out.push(Decision {
            about: "countries",
            decided: format!(
                "{} is reached over {} from {} alone",
                service.name.value,
                exposed.join(", "),
                countries.join(", ")
            ),
            because: format!(
                "its countries (services.countries, line {}), by DB-IP's IP to Country Lite \
                 (CC BY 4.0), fetched daily and kept: an additional factor against the \
                 internet's noise, never the protection itself; where no version is believed, \
                 by the month the image carries, which the ruleset is loaded with: never from \
                 the whole internet for want of data",
                service
                    .countries
                    .first()
                    .map_or(0, |first| first.defined.line())
            ),
        });
    }
    out
}

/// What the resolver refuses as a threat, and what it never refuses
/// (decision 0089): the project's feeds of names and addresses, the names
/// the machine needs itself, and the names the project lets through on
/// every machine.
fn threats(config: &Config) -> Vec<Decision> {
    let Some(protection) = crate::threats::of(config) else {
        return Vec::new();
    };
    let feeds: Vec<String> = protection
        .feeds
        .iter()
        .map(|feed| format!("{} ({})", feed.provider(), feed.terms()))
        .collect();
    let line = config
        .threats
        .as_ref()
        .map_or(0, |threats| threats.defined.line());
    let because = format!(
        "this machine resolves upstream, and the project takes them (`threats`, line {line} of \
         its file)"
    );
    let decided = if feeds.is_empty() {
        "nothing: the project takes no feed of names or addresses".to_owned()
    } else {
        format!("refused as the feeds list them: {}", feeds.join(", "))
    };
    let names: Vec<&str> = protection
        .passed
        .iter()
        .map(|passed| passed.name.as_str())
        .collect();
    let mut out = vec![
        Decision {
            about: "threats",
            decided,
            because,
        },
        Decision {
            about: "exempt",
            decided: names.join(", "),
            because: "what the machine and atomos need themselves -- its domain, the names it \
                      serves and reaches, where it takes its updates and its feeds from, the \
                      hosts atomos's own tools reach -- whatever a feed lists"
                .to_owned(),
        },
    ];
    let allowed: Vec<String> = protection
        .allowed
        .iter()
        .map(|allowed| {
            if allowed.networks.is_empty() {
                allowed.name.clone()
            } else {
                format!("{} (for {})", allowed.name, allowed.networks.join(", "))
            }
        })
        .collect();
    if !allowed.is_empty() {
        let lines: Vec<String> = protection
            .allowed
            .iter()
            .map(|allowed| allowed.at.line.to_string())
            .collect();
        out.push(Decision {
            about: "allowed",
            decided: allowed.join(", "),
            because: format!(
                "the project's allowances, at line {} of its file, which hold on the machines \
                 they name, every machine where they name none, for the clients of the \
                 networks they name",
                lines.join(", ")
            ),
        });
    }
    out
}

/// The files atomos writes that a copy replaces, as the configuration says
/// (Q-099). Written down rather than derived -- but one of atomos's own files
/// is not what atomos made it, and that is said every time, where every other
/// thing a build decides is said.
fn replaced_by_a_copy(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config
        .files
        .iter()
        .filter(|file| file.replaces_atomos())
        .map(|file| Decision {
            about: "replaced",
            decided: format!("{} by {}", file.to.value, file.from.value),
            because: format!(
                "`replaces_atomos` says so at line {}, and atomos would write it otherwise",
                file.replaces_atomos
                    .as_ref()
                    .map_or(file.to.defined.line(), |replaces| replaces.defined.line())
            ),
        })
}

/// What is proprietary in this machine's image (D-20261229-1147-10,
/// [`crate::proprietary`]): its microcode and firmware on real hardware,
/// each category's firmware and the video decoding of its graphics, a
/// desktop session's GStreamer sets with codecs under patent pools, and
/// the browser a desktop session or a kiosk's page carries, with its own --
/// or nothing, on a virtual machine that decodes nothing.
fn proprietary(config: &Config) -> Decision {
    let categories = crate::schema::hardware::chosen(&config.hardware);
    let mut taken = Vec::new();
    if crate::proprietary::microcode_and_firmware(config) {
        taken.push("both vendors' processor microcode, loaded early".to_owned());
        taken.push("the general firmware".to_owned());
    }
    if crate::proprietary::microcode_and_firmware(config) && !categories.is_empty() {
        let words: Vec<&str> = categories.iter().map(|category| category.word()).collect();
        taken.push(format!("the firmware of {}", words.join(", ")));
    }
    if categories.iter().any(|category| category.is_graphics()) {
        taken.push("hardware video decoding through VA-API, H.264 and HEVC among it".to_owned());
    }
    if crate::media::framework(config) {
        taken.push(
            "GStreamer's bad, ugly and libav sets for the desktop session's apps, H.264, HEVC and \
             AAC among them"
                .to_owned(),
        );
    }
    let page = config
        .kiosk
        .as_ref()
        .is_some_and(|kiosk| kiosk.value.url.is_some());
    if crate::media::framework(config) || page {
        taken.push("Chromium, built with H.264 and AAC".to_owned());
    }
    let because = format!(
        "every image carries the proprietary parts its hardware needs, and building it agrees \
         to their terms ({})",
        crate::proprietary::PAGE
    );
    if taken.is_empty() {
        return Decision {
            about: "proprietary",
            decided: "nothing proprietary".to_owned(),
            because: format!(
                "a virtual machine's processor runs the microcode its host loads, its hardware \
                 needs no firmware and nothing on it decodes media; {because}"
            ),
        };
    }
    Decision {
        about: "proprietary",
        decided: taken.join("; "),
        because,
    }
}

/// Which country a wireless card is told it is in, when there is one (Q-067).
fn wireless_country(config: &Config) -> Option<Decision> {
    let wifi = config
        .hardware
        .iter()
        .any(|driver| driver.value == crate::schema::hardware::Hardware::Wifi);
    if !wifi {
        return None;
    }
    let country = crate::country::of(config);
    Some(Decision {
        about: "wireless country",
        decided: country.code,
        because: match country.line {
            Some(line) => format!("{}, line {line} of the project file", country.because),
            None => country.because,
        },
    })
}

/// Where this machine asks about names, as its one derived answer says
/// ([`Config::resolution`], Q-053), and whether it forwards: a machine that
/// serves a network is a router, and one that only joins is not (§12).
///
/// A machine that serves a network runs the resolver for it, and asks it;
/// so does one whose `dns` block names the resolvers it asks, and one on a
/// network a machine of its project runs, which it asks every name over
/// TLS (Q-634). One that only joins networks nobody here runs takes what
/// they hand out, and one nothing names a resolver asks nobody.
fn resolver_and_forwarding(config: &Config) -> Vec<Decision> {
    let provided: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .map(|network| network.name.value.as_str())
        .collect();
    // The networks whose clients ask its resolver: those it serves DNS on
    // (roadmap M3.172).
    let resolving: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dns))
        .map(|network| network.name.value.as_str())
        .collect();
    let joins = if config.networks.is_empty() {
        "it is on no network of its own making".to_owned()
    } else if provided.is_empty() {
        "it only joins networks: every one of them is `role: consumer`".to_owned()
    } else {
        format!(
            "it serves no names on {}: `without` leaves the DNS out",
            provided.join(", ")
        )
    };
    let serves = (!provided.is_empty()).then(|| format!("it serves {}", provided.join(", ")));
    let forwarding = Decision {
        about: "forwarding",
        decided: if serves.is_some() { "on" } else { "off" }.to_owned(),
        because: serves.unwrap_or_else(|| joins.clone()),
    };
    let serves = (!resolving.is_empty()).then(|| format!("it serves {}", resolving.join(", ")));
    let (decided, because) = match config.resolution() {
        Resolution::Local(forwarding_to) => {
            let asked = match &serves {
                Some(why) => format!("{why}, and its clients ask it"),
                None => "it asks its own resolver".to_owned(),
            };
            let resolver = Decision {
                about: "resolver",
                decided: "this machine, on the loopback".to_owned(),
                because: serves.unwrap_or_else(|| match forwarding_to {
                    Forwarding::Project => "the project's machines that run its networks answer \
                                            every name it asks, over TLS"
                        .to_owned(),
                    Forwarding::Upstream(_) | Forwarding::Alone => {
                        "its `dns` block names the resolvers it asks".to_owned()
                    }
                }),
            };
            let mut decided = vec![resolver, forwarding, dnssec(config, asked)];
            decided.extend(project_names(config));
            return decided;
        }
        Resolution::Assigned => ("whatever the network hands out".to_owned(), joins),
        Resolution::Absent if config.networks.is_empty() => {
            ("none: it asks nothing beyond itself".to_owned(), joins)
        }
        Resolution::Absent => (
            "none: it asks nothing beyond its networks".to_owned(),
            "its addresses are fixed, none of them on its way out, no network it is on tells \
             it a resolver, and no `dns` block names one"
                .to_owned(),
        ),
    };
    vec![
        Decision {
            about: "resolver",
            decided,
            because,
        },
        forwarding,
    ]
}

/// Where the machine's own resolver asks the project's names, where it is
/// on networks the project's machines run ([`Config::project_zones`]): of
/// those machines' resolvers, which alone know them, over TLS under each
/// one's name there (Q-634).
fn project_names(config: &Config) -> Option<Decision> {
    let zones = config.project_zones();
    let mut resolvers: Vec<String> = Vec::new();
    let mut networks: Vec<&str> = Vec::new();
    for zone in &zones {
        for resolver in &zone.resolvers {
            let said = format!("{} ({})", resolver.name, resolver.address);
            if !resolvers.contains(&said) {
                resolvers.push(said);
            }
        }
        if !networks.contains(&zone.network.as_str()) {
            networks.push(&zone.network);
        }
    }
    if zones.is_empty() {
        return None;
    }
    Some(Decision {
        about: "project names",
        decided: format!(
            "asked over TLS on port {} of {}, their signatures unchecked",
            atomos_dns::TLS_PORT,
            resolvers.join(", ")
        ),
        because: format!(
            "the project's machines that run {} alone know them, and sign none of them",
            networks.join(", ")
        ),
    })
}

/// What the machine's own resolver checks: every answer's signatures,
/// unless the configuration says otherwise in so many words (Q-151) --
/// `asked` saying who asks it.
fn dnssec(config: &Config, asked: String) -> Decision {
    match config
        .dns
        .as_ref()
        .and_then(|dns| dns.value.dnssec.as_ref())
        .filter(|dnssec| !dnssec.value)
    {
        Some(off) => Decision {
            about: "dnssec",
            decided: "answers passed on unchecked".to_owned(),
            because: format!("`dns.dnssec` at line {} says so", off.defined.line()),
        },
        None => Decision {
            about: "dnssec",
            decided: "every answer checked against the root's keys".to_owned(),
            because: asked,
        },
    }
}

/// How the resolver asks the resolvers upstream (M3.55): over TLS on port
/// 853, under the name they prove -- written, or following from resolvers
/// atomos knows ([`crate::schema::dns::KNOWN`]) -- or in the clear where
/// `tls_name: none` says so.
fn upstream(config: &Config) -> Option<Decision> {
    let dns = &config.forwards_to()?.value;
    let first = dns.upstream.first()?;
    if let Some(clear) = dns.in_the_clear() {
        return Some(Decision {
            about: "upstream",
            decided: format!("asked in the clear, on port {}", atomos_dns::PORT),
            because: format!(
                "`dns.tls_name: none` at line {} says so",
                clear.defined.line()
            ),
        });
    }
    let name = dns.proven_name()?;
    let because = match &dns.tls_name {
        Some(written) => format!("`dns.tls_name` at line {}", written.defined.line()),
        None => format!(
            "every resolver `dns.upstream` names, from line {}, is one atomos knows, and all \
             prove that name",
            first.defined.line()
        ),
    };
    Some(Decision {
        about: "upstream",
        decided: format!(
            "asked over TLS on port {}, as {}",
            atomos_dns::TLS_PORT,
            name.value
        ),
        because,
    })
}

/// Whether anything the machine writes outlives a boot, and where: a property
/// of the configuration, not of the delivery (Q-063, Q-114) -- its pools.
/// Without one, its people's homes are named among what does not
/// ([`Config::homes`]).
fn persistence(config: &Config) -> Decision {
    let target = config.target.value;
    let named = format!("`target: {}`", target.word());
    if let Some(pool) = config.state_holder().filter(|_| config.is_persistent()) {
        let on = if target == Target::Vm {
            "a data partition the build makes for it"
        } else {
            "a pool"
        };
        return Decision {
            about: "persistence",
            decided: format!("on the pool {}", pool.name.value),
            because: format!(
                "{named} has {on}, so what it keeps there -- its journal, its device vault, the \
                 datasets it mounts -- outlives a boot"
            ),
        };
    }
    // Its people's homes by name, where it has any: what they save is
    // written in memory too (D-20261229-1348; `state-in-memory`).
    let homes = config.homes();
    let homes = if homes.is_empty() {
        String::new()
    } else {
        format!(
            " -- not even what is saved in {} --",
            crate::state::named(&homes)
        )
    };
    // The installer writes such a machine's disks all the same: no pool
    // is no installation less (the boot set's disks, Q-508; a virtual
    // machine's one, decision 0141).
    let written = match target {
        Target::Installation => "the disks of its boot set",
        Target::Vm => "its one disk",
    };
    Decision {
        about: "persistence",
        decided: "none: a stateless image".to_owned(),
        because: format!(
            "{named} declares no pool, so nothing written while it runs outlives a boot{homes}, \
             and {} creates none when it installs the machine (Q-370 as amended), but lays out \
             {written} all the same",
            atomos_terms::ATOMOS_SETUP
        ),
    }
}

/// How many disks carry the boot region of an installed machine (Q-508,
/// the storage design's §3.1): the level `boot.disks` writes, or two, the
/// standard -- recommending three where a pool survives two of its disks,
/// so that the machine starts as long as its pool lives. Nothing for a
/// virtual machine, whose one disk's redundancy is the hypervisor's
/// (decision 0141).
fn boot_set(config: &Config) -> Option<Decision> {
    if config.target.value != Target::Installation {
        return None;
    }
    let level = config.boot_level();
    let decided = match level.survives() {
        0 => format!(
            "{} disk, {}: the machine does not start once it is lost",
            level.disks(),
            level.said()
        ),
        lost => format!(
            "{} disks, {}: the machine starts with {lost} of them lost",
            level.disks(),
            level.said()
        ),
    };
    let standard = || {
        let standard = "it is atomos's standard where `boot.disks` is not written (Q-508, \
                        decision 0100)";
        config
            .pools
            .iter()
            .find(|pool| pool.survives() >= 2)
            .map_or_else(
                || standard.to_owned(),
                |pool| {
                    format!(
                        "{standard}; the pool {} survives {} of its disks, and `boot.disks: 3` \
                         starts the machine as long as it lives where three of its disks suit \
                         -- recommended (the storage design's §3.1)",
                        pool.name.value,
                        pool.survives()
                    )
                },
            )
    };
    let because = config.boot.as_ref().map_or_else(standard, |boot| {
        format!(
            "`{}: {}`, line {} of its file",
            crate::schema::boot::DISKS,
            boot.value.disks.value,
            boot.value.disks.defined.line()
        )
    });
    Some(Decision {
        about: "boot set",
        decided,
        because,
    })
}

/// Where the machine's services keep what outlives a start (decision 0094):
/// on the state pool, each place a dataset of its own; without a
/// pool, in memory and lost at every start, by design; and the last version
/// marked good, where the machine takes updates, in its TPM.
fn state(config: &Config) -> Vec<Decision> {
    let places = config.state_places();
    let services: Vec<String> = config
        .services
        .iter()
        .map(|service| format!("what the service {} keeps", service.name.value))
        .collect();
    let held: Vec<&str> = places
        .iter()
        .map(|place| place.holds)
        .chain(services.iter().map(String::as_str))
        .collect();
    let mut out = vec![match config.state_holder() {
        Some(pool) => Decision {
            about: "state",
            decided: format!("kept on the pool {}: {}", pool.name.value, held.join(", ")),
            because: format!(
                "the machine has a pool, so each place its services keep state in is a \
                 dataset of its own on it, which outlives a boot: {}",
                places
                    .iter()
                    .map(|place| format!("{}/{} at {}", pool.name.value, place.dataset, place.path))
                    .chain(config.services.iter().map(|service| format!(
                        "{}/{} at {}",
                        pool.name.value,
                        service.name.value,
                        crate::schema::services::state_of(&service.name.value)
                    )))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        },
        None => Decision {
            about: "state",
            decided: format!("in memory, lost at every boot: {}", held.join(", ")),
            because: format!(
                "no pool is declared to keep it on, so {}",
                places
                    .iter()
                    .map(|place| format!("the machine loses {}", place.lost))
                    .chain(config.services.iter().map(|service| format!(
                        "the service {} loses what it wrote into {}",
                        service.name.value,
                        crate::schema::services::state_of(&service.name.value)
                    )))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        },
    }];
    if config.published.is_some() {
        out.push(Decision {
            about: "state",
            decided: "the last version marked good kept in the TPM".to_owned(),
            because: "the machine takes updates, and what holds a version while the TPM's \
                      minimum is ahead of the clock outlives every boot, with a pool or \
                      without (decision 0078)"
                .to_owned(),
        });
    }
    out
}

/// The filesystem of the pools, for a machine with any: ZFS, the one
/// (decision 0054), and with it a module built for the image's kernel. Not a
/// field: which OpenZFS is atomos's, and a machine without a pool gets none.
fn filesystem(config: &Config) -> Option<Decision> {
    config.is_persistent().then(|| Decision {
        about: "filesystem",
        decided: "ZFS, OpenZFS built for this image's kernel".to_owned(),
        because: "a pool is ZFS (decision 0054): the build compiles the OpenZFS release this \
                  atomos pins, once per kernel, and signs its module with the project's Secure \
                  Boot db key"
            .to_owned(),
    })
}

/// How many of its disks each pool survives where it does not say
/// (Q-509): atomos's standard, the decision table's number for its count of
/// disks ([`atomos_hardware::redundancy`]), and the layout the machine
/// creates it with -- the most the table says over every medium its disks
/// may be, until the installation's plan reads their medium (M19.17).
fn redundancy(config: &Config) -> Vec<Decision> {
    config
        .pools
        .iter()
        .filter(|pool| pool.survives.is_none())
        .map(|pool| {
            let layout = pool.layout();
            Decision {
                about: "redundancy",
                decided: format!(
                    "the pool {} survives {} of its {} disk(s): {}",
                    pool.name.value,
                    layout.survives(),
                    pool.disks.value,
                    layout.said()
                ),
                because: format!(
                    "`survives` is atomos's standard where it is not written (Q-509, decision \
                     0100): the table says {}",
                    crate::schema::storage::the_table_says(pool.disks.value)
                ),
            }
        })
        .collect()
}

/// Where the journal is kept, and how much of it (Q-136): on the pool that
/// holds the machine's state, at most a tenth of it -- atomos's standard --
/// or in memory, for the security evidence's period, which the project's
/// `retention` writes (decision 0160).
fn journal(config: &Config) -> Decision {
    let days = config.journal_keeps();
    let how_long = format!(
        "the journal is security evidence, and the project's `retention.security_evidence` \
         says {days} days, line {} of its file",
        config.retention.security_evidence.at.line
    );
    match config.journal_pool() {
        Some(pool) => Decision {
            about: "journal",
            decided: format!(
                "kept on the pool {}, a tenth of it at most, {days} days",
                pool.name.value
            ),
            because: format!(
                "it is the pool that holds the machine's state, and the journal has a dataset of \
                 its own there, which atomos's standard bounds; {how_long}"
            ),
        },
        None => Decision {
            about: "journal",
            decided: format!("in memory, at most 64 MiB, {days} days"),
            because: format!("no pool is declared, so it is lost at every boot; {how_long}"),
        },
    }
}

/// How much the machine's programs say (decision 0352): what somebody needs
/// the morning after, the standard -- nothing debugs by default
/// (CONTRIBUTING §12d), and no file writes it -- or, where the image file's
/// `diagnostics` raises it, debug detail for the components it names into
/// the diagnostic record until the day it expires.
fn detail(config: &Config) -> Decision {
    match &config.diagnostics {
        None => Decision {
            about: "detail",
            decided: "normal: every program says what somebody needs the morning after, and none \
                      debugs"
                .to_owned(),
            because:
                "nothing debugs by default, the standard (CONTRIBUTING §12d): debug detail is \
                      personal detail, written for a search in the image file's `diagnostics`"
                    .to_owned(),
        },
        Some(diagnostics) => Decision {
            about: "detail",
            decided: format!(
                "debug for {}, into the diagnostic record, until {}",
                diagnostics.value.raised().join(", "),
                diagnostics.value.expires.value
            ),
            because: format!(
                "the image file's `diagnostics`, line {}, raises it; the kernel's and systemd's \
                 own daemons' debug lines go to the machine's journal, which a journald \
                 namespace cannot take",
                diagnostics.defined.line()
            ),
        },
    }
}

/// What the logins hold of the memory where a seat session -- a desktop
/// session or a kiosk -- runs as logins do ([`crate::memory`], measurement
/// 0193). Without one, every image holds its logins to a quarter, which is
/// no derivation but what every image has.
fn memory(config: &Config) -> Option<Decision> {
    let seat = crate::seat::SeatSession::of(config)?;
    let shares = crate::memory::Shares::of(config);
    let accounts: Vec<String> = seat
        .accounts()
        .iter()
        .map(|account| format!("{}'s", account.value))
        .collect();
    Some(Decision {
        about: "memory",
        decided: format!(
            "every login together holds {}% of the memory and {}% more in swap, each login \
             {}%, each account {}% but {}, which hold what every login together may; the \
             services' floor of {}% is no login's, {}% of the memory guaranteed the services \
             and each that must survive what it runs in, and {}% of the logins' protected \
             from the machine's background work",
            shares.logins,
            shares.logins_swapped,
            shares.login,
            shares.account,
            accounts.join(" and "),
            shares.floor(),
            shares.services_guaranteed,
            shares.logins_protected
        ),
        because: format!(
            "{}, line {}, runs as logins do, and a quarter starved a desktop session \
             (Q-229, measurement 0193)",
            seat.named(),
            seat.line()
        ),
    })
}

/// A single machine's address on a network its project provides, where its
/// file writes none (projects.md, Addresses): derived from its name, and --
/// where its name leads to a host another holds -- the next free one, said
/// with whose that host is.
fn addresses_from_names(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config.networks.iter().filter_map(|network| {
        let derived = network.from_the_name.as_ref()?;
        let on = &network.name.value;
        let address = network.address.value.fixed()?.host();
        let moved = derived
            .moved_past
            .as_ref()
            .map_or_else(String::new, |held| {
                format!(
                    "; its name leads to {}, {}, and it takes the next free host",
                    held.address, held.by
                )
            });
        Some(Decision {
            about: "address",
            decided: format!("{address} on {on}, from its name"),
            because: format!(
                "{} writes no address on {on}, which {} provides: one is derived from its name, \
                 among the range's hosts outside the run handed out, and its provider's \
                 resolver answers the name with it{moved}",
                config.name.value, derived.provider
            ),
        })
    })
}

/// What a machine that runs a network answers there of its project's other
/// machines (round 15): one decision a network, each machine with its name
/// and the address it is answered as.
fn neighbours(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config
        .networks
        .iter()
        .filter(|network| !network.neighbours.is_empty())
        .map(|network| {
            let told: Vec<String> = network
                .neighbours
                .iter()
                .map(|neighbour| match neighbour.address() {
                    Some(address) => format!("{} as {address}", neighbour.name),
                    None => format!("{} as its lease", neighbour.name),
                })
                .collect();
            Decision {
                about: "names",
                decided: format!("on {}: {}", network.name.value, told.join("; ")),
                because: format!(
                    "this machine runs {}, and the project's other machines on it are asked for \
                     there, by their names",
                    network.name.value
                ),
            }
        })
}

/// What a machine of a project trusts of its own (round 15): the project's
/// CA root, where a machine of the project serves NTS with a certificate
/// of it.
fn trust(config: &Config) -> Option<Decision> {
    let trust = config.trust.as_ref()?;
    Some(Decision {
        about: "trust",
        decided: if trust.root.is_some() {
            "the instance's root, among the authorities every client here reads".to_owned()
        } else {
            "nothing of the instance's yet: its root is not made".to_owned()
        },
        because: trust.because(),
    })
}

/// Each organisation's authority the project names (D-20261223-0652-4): its
/// name, fingerprint and end, and the names it counts for -- the project's
/// domain and every name below it, or the narrower subtrees within it its
/// own constraints permit (D-20261224-1413-11) -- never atomos's own
/// fetches (Q-568), nor Java's, which ignores the constraint; and the forms
/// of name no constraint holds, which a program may trust it for whatever
/// they name (decision 0391 and its amendment of 2027-01-01).
fn authorities(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config.authorities.iter().map(|authority| Decision {
        about: "authority",
        decided: format!(
            "{}, SHA-256 {}, until {}: trusted by the people's programs here for {}, and never by \
             atomos's own nor by Java's keystore, which would trust it for every name",
            authority.name,
            authority.fingerprint,
            atomos_cryptography::certificate::written(authority.ends)
                .unwrap_or_else(|_| format!("{} seconds after 1970", authority.ends)),
            counted(&authority.names)
        ),
        because: "the project names it among its `authorities`; an organisation that holds its \
                  key can read the encrypted traffic of these names on this machine, and of no \
                  others where a program trusts a certificate by a form of name its library \
                  holds -- not by a common name without a dot in OpenSSL's programs, the \
                  subject's own name, an SRV-ID or another `otherName`, a URI or an \
                  `SmtpUTF8Mailbox` in GnuTLS's (D-20261224-1413-11, Q-568, decision 0391)"
            .to_owned(),
    })
}

/// The names an authority counts for, as a person reads them: each subtree
/// and every name below it, or the names below it alone where it is
/// written with a leading dot (RFC 5280, 4.2.1.10).
fn counted(names: &[String]) -> String {
    names
        .iter()
        .map(|name| match name.strip_prefix('.') {
            Some(below) => format!("every name below {below}"),
            None => format!("{name} and every name below it"),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The order a machine with several ways out takes them in (Q-272,
/// multi-WAN): the first while it is up, the next when it is not, each by
/// its routing table, which its `priority` derives.
fn ways_out(config: &Config) -> Option<Decision> {
    if !config.multi_wan() {
        return None;
    }
    let ways = config.ways_out();
    // Each with its metric: a way out of several says its priority, or the
    // configuration was refused before it was decided about.
    let order: Vec<String> = ways
        .iter()
        .filter_map(|network| {
            let table = network.route_table()?;
            Some(format!("{} (table {table})", network.name.value))
        })
        .collect();
    Some(Decision {
        about: "ways out",
        decided: format!(
            "{}: the first while it is up, the next when its cable is out or it is gone, \
             and the first again when it is back",
            order.join(", then ")
        ),
        because: format!(
            "`networks.priority` orders them, at lines {}: each its routes in a table of its \
             own, asked in that order, one whose link is down left aside; and what arrives by \
             one, and what this machine answers from its address there, routed by that one, \
             whichever is first",
            ways.iter()
                .filter_map(|network| network.priority.as_ref())
                .map(|priority| priority.defined.line().to_string())
                .collect::<Vec<_>>()
                .join(" and ")
        ),
    })
}

/// What the internet reaches, on a machine with an exposed network (Q-336):
/// every opening on it, service by service -- `WireGuard`'s access, and
/// whatever else the configuration names the network for -- and, said in so
/// many words, nothing else.
fn exposure(config: &Config) -> Option<Decision> {
    config.exposed_network()?;
    let reached: Vec<String> = crate::openings::internet_reachable(config)
        .iter()
        .map(|opening| {
            // A link's port says what crosses it, which is what the
            // internet reaches through it (realuse-r12-1).
            let across = match opening.of() {
                crate::openings::Of::Link(name) => config
                    .links
                    .iter()
                    .find(|link| link.name == *name)
                    .map_or_default(|link| {
                        format!(
                            ", across which {} and {} reach each other on {LINK_CARRIES}",
                            link.sends.join(" and "),
                            theirs(link)
                        )
                    }),
                _ => String::new(),
            };
            format!(
                "{} on {}/{}{across}",
                opening.because(),
                opening.protocol().word(),
                opening.port()
            )
        })
        .fold(Vec::new(), |mut once, said| {
            // An opening of every way out the internet reaches into is said
            // once (Q-272).
            if !once.contains(&said) {
                once.push(said);
            }
            once
        });
    let decided = if reached.is_empty() {
        "nothing".to_owned()
    } else {
        format!("{}, and nothing else", reached.join(", "))
    };
    Some(Decision {
        about: "exposure",
        decided,
        because: format!(
            "the internet reaches into {}, and reaches what is named for it there",
            config
                .ways_out()
                .iter()
                .filter(|network| network.marked_exposed().is_some())
                .map(|network| network.name.value.as_str())
                .collect::<Vec<_>>()
                .join(" and ")
        ),
    })
}

/// What crosses each link between sites, each direction said (Q-274,
/// realuse-r12-1): which network of this end reaches which of the other's,
/// and which of the other's reaches which here, on what -- and, said in so
/// many words, nothing else.
fn crossing(config: &Config) -> Vec<Decision> {
    config
        .links
        .iter()
        .map(|link| {
            let ours = link.sends.join(" and ");
            let theirs = theirs(link);
            Decision {
                about: "across link",
                decided: format!(
                    "{}: from {ours} to {theirs}, and from {theirs} to {ours}, on {LINK_CARRIES}; \
                     nothing else crosses",
                    link.name
                ),
                because: format!(
                    "`links.networks` names them, at line {}: a connection may be \
                     opened either way between them, its answers come back by the connection \
                     table, and a network not named crosses in neither direction",
                    link.named.line
                ),
            }
        })
        .collect()
}

/// The networks a link names of its other end, by their machine:
/// `gw02's branch and gw02's guests`.
fn theirs(link: &crate::project::LinkEnd) -> String {
    link.peer
        .carries
        .iter()
        .map(|carried| format!("{}'s {}", link.peer.name, carried.network))
        .collect::<Vec<_>>()
        .join(" and ")
}

/// What a link carries between two networks it names, as the summary says
/// it in its `across link` and `exposure` rows: every port, which a route
/// narrowed to ports would not (Q-336: services, never ports).
const LINK_CARRIES: &str = "every TCP and UDP port and an echo";

/// The SYN proxy's decision, where a TCP port the internet reaches is
/// proxied ([`crate::filtering::proxied`]).
fn syn_proxy(config: &Config) -> Option<Decision> {
    use crate::filtering;
    let proxied: Vec<String> = filtering::proxied(config)
        .iter()
        .map(|opening| format!("tcp/{} on {}", opening.port, opening.network))
        .collect();
    if proxied.is_empty() {
        return None;
    }
    Some(Decision {
        about: "syn proxy",
        decided: format!(
            "{}, under a flood, with segments of {}",
            proxied.join(", "),
            filtering::PROXIED_MSS
        ),
        because: format!(
            "the internet reaches it: under a flood, a handshake is answered with a cookie \
             before the connection table keeps anything of it, so that forged SYNs fill no \
             table, and a sender is counted once it answered; below the threshold, which \
             atomos-connection-table derives from the table at every start so that a flood \
             holds at most a {}th of it, a client keeps every option it offered. The segment size \
             is one the narrowest common path holds, as the proxy answers before it knows \
             the path",
            filtering::FLOOD_SHARE
        ),
    })
}

/// What the firewall decides before it tracks a connection, and how large
/// its table is, where the configuration decides it
/// ([`crate::filtering`]): the SYN proxy and bogons where the internet
/// reaches in, reverse paths loose on a tunnel, fragments where nothing
/// needs one, the table a share of the memory where the machine carries
/// other machines' connections.
fn filtering(config: &Config) -> Vec<Decision> {
    use crate::filtering;
    let mut out: Vec<Decision> = syn_proxy(config).into_iter().collect();
    let untracked: Vec<String> = filtering::untracked(config)
        .iter()
        .map(|port| format!("udp/{} on {}", port.port, port.network))
        .collect();
    if !untracked.is_empty() {
        out.push(Decision {
            about: "untracked",
            decided: untracked.join(", "),
            because: "WireGuard, where the internet reaches it: kept from the connection table, \
                      so that a forged datagram is no entry of it; WireGuard limits each \
                      sender's handshakes itself"
                .to_owned(),
        });
    }
    let translated = filtering::translated(config);
    if !translated.is_empty() {
        out.push(Decision {
            about: "idle timeout",
            decided: format!(
                "{} s for a connection out of {}, the kernel's {} s for every other",
                filtering::ESTABLISHED_SECONDS,
                translated.join(" and "),
                filtering::ESTABLISHED_DEFAULT_SECONDS
            ),
            because: "a translator forgets an idle connection after two hours and four minutes \
                      at the least (RFC 5382), longer than TCP's keepalive; one routed or to this \
                      machine is not taken up again where the SYN proxy answers, and is kept"
                .to_owned(),
        });
    }
    let exposed: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.marked_exposed().is_some())
        .map(|network| network.name.value.as_str())
        .collect();
    if !exposed.is_empty() {
        out.push(Decision {
            about: "bogons",
            decided: format!("refused on {}", exposed.join(" and ")),
            because: "no sender on the internet has an address of the special-purpose blocks \
                      (RFC 6890) -- where this machine's own address there is one the internet \
                      routes to"
                .to_owned(),
        });
    }
    let tunnels = config.tunnels();
    if !tunnels.is_empty() {
        out.push(Decision {
            about: "reverse path",
            decided: format!("strict, but loose on {}", tunnels.join(" and ")),
            because: "what a tunnel carries is routed asymmetrically by its nature".to_owned(),
        });
    }
    let unfragmented = filtering::unfragmented(config);
    if !unfragmented.is_empty() {
        out.push(Decision {
            about: "fragments",
            decided: format!("to this machine, dropped on {}", unfragmented.join(" and ")),
            because: "nothing this machine runs or translates there takes one: no service over \
                      UDP of the operator's, no WireGuard, no link, no TCP port the internet \
                      reaches, nothing translated out of it"
                .to_owned(),
        });
    }
    if let Some(share) = filtering::connection_share(config) {
        out.push(Decision {
            about: "connections",
            decided: format!(
                "{share} % of the memory, {} entries at least",
                crate::schema::firewall::CONNECTION_TABLE
            ),
            because: "this machine carries other machines' connections: it serves a network, or \
                      the internet reaches something of its (measurement 0097)"
                .to_owned(),
        });
    }
    out
}

/// What each service of the project's runs as and is granted (M3.22), none
/// of which the file says: an account of its own, under the baseline, which
/// owns what it keeps; the one capability that binds a port below 1024,
/// where it answers on one; and none of its package's own units, which
/// would run the program a second time, unconfined.
fn services(config: &Config) -> impl Iterator<Item = Decision> + '_ {
    config.services.iter().map(|service| {
        let name = &service.name.value;
        let mut decided =
            format!("{name} runs as an account of its own, {name}, under atomos's baseline");
        let mut because = format!(
            "`services.name` declares it at line {}, a service's unit is atomos's to \
             confine, and what it keeps outlives a start, and a user of the moment would \
             leave it to whoever is given its uid next",
            service.name.defined.line()
        );
        if let Some((port, _)) = service
            .ports()
            .find(|(port, _)| port.number < crate::schema::services::PRIVILEGED)
        {
            decided += ", granted the one capability that binds a port below 1024";
            because += "; it answers on ";
            because += &port.written();
        }
        if let Some(package) = &service.package {
            let package = &package.value;
            decided += "; the units ";
            decided += package;
            decided += " enables do not start";
            because += "; ";
            because += package;
            because += " brings the program, and the service is the unit atomos writes";
        }
        Decision {
            about: "service",
            decided,
            because,
        }
    })
}

/// What a build produces, which no file writes: the UKI the machine boots
/// and the system for its slot, of every target alike -- every delivery the
/// installer's, laid out for where it goes (decisions 0133 and 0141).
fn output(config: &Config) -> Decision {
    let line = config.target.defined.line();
    Decision {
        about: "built",
        decided: "uki".to_owned(),
        because: match config.target.value {
            Target::Installation => format!(
                "`target: installation`, line {line}: an installation boots its UKI, which the \
                 installer lays onto the machine's disks"
            ),
            Target::Vm => format!(
                "`target: vm`, line {line}: a virtual machine boots its UKI, which the installer \
                 lays onto its disk, the one raw image every hypervisor imports (`atomos \
                 installer write <file>.img <machine>`)"
            ),
        },
    }
}
