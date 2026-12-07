// SPDX-License-Identifier: Apache-2.0

//! What a machine's containers claim (Q-142, Q-218, Q-219, Q-259): each runs,
//! from the image the build baked in -- Podman's own store holds no image --
//! in its own range of ids, at its address on its network, in its pod where
//! it has one, asking the machine's resolver; the network's bridge has the
//! machine's address; and a container or a pod on a port is reached as a
//! site from the networks it names and from no other. Its unit is held under
//! its ceiling where the hardening's claims are derived.

use super::{Breaker, Check, Expectation, Level, Origin, Port, Why, quoted};
use crate::schema::containers::{Container, IDS, Placed, podman_name};
use crate::schema::{Config, Runs, Served};

/// Every claim about containers and pods.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for container in &config.containers {
        out.extend(of_the_container(config, container));
    }
    for pod in &config.pods {
        out.push(pod_runs(pod, &config.units_of(&pod.served())));
    }
    for place in config.placed() {
        out.extend(placed(config, &place));
    }
    for network in config.container_networks() {
        out.extend(bridged(config, network));
    }
    if let Some(first) = config.containers.first() {
        out.push(fetched_nothing(first));
        out.push(no_dhcp_proxy(first));
    }
    out
}

/// Fields of a container or a pod, as its block names them, for the claims
/// to point at.
struct Fields {
    name: &'static str,
    network: &'static str,
    address: &'static str,
    port: &'static str,
    reachable_from: &'static str,
    exposure: &'static str,
}

/// [`Fields`] of what runs.
fn fields(runs: Runs) -> Fields {
    match runs {
        Runs::Pod => Fields {
            name: "pods.name",
            network: "pods.network",
            address: "pods.address",
            port: "pods.port",
            reachable_from: "pods.reachable_from",
            exposure: "exposure.pods",
        },
        Runs::Container | Runs::App => Fields {
            name: "containers.name",
            network: "containers.network",
            address: "containers.address",
            port: "containers.port",
            reachable_from: "containers.reachable_from",
            exposure: "exposure.containers",
        },
    }
}

/// A command run through the shell, as a claim asks it.
fn shell(script: String) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script]
}

/// Its root read-only (Q-261), where it does not say it writes there: as
/// Podman started it. Broken by its unit's file told otherwise, and the
/// container started again from it.
fn read_only(container: &Container) -> Option<Expectation> {
    if container.writes_its_root() {
        return None;
    }
    let name = &container.name.value;
    let unit = quoted(&format!("{name}.service"));
    let file = quoted(&format!("/etc/containers/systemd/{name}.container"));
    let restarted = format!("systemctl daemon-reload && systemctl restart {unit}");
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("sed -i 's/^ReadOnly=true$/ReadOnly=false/' {file} && {restarted}"),
            mends: format!("sed -i 's/^ReadOnly=false$/ReadOnly=true/' {file} && {restarted}"),
        },
        id: format!("containers:read_only/{name}"),
        level: Level::Three,
        origin: Origin::written(
            "containers.writable",
            container
                .writable
                .as_ref()
                .map(|writable| writable.defined.line()),
        ),
        check: Check::CommandOutputContains {
            argv: vec![
                "podman".to_owned(),
                "container".to_owned(),
                "inspect".to_owned(),
                "--format".to_owned(),
                "[{{.HostConfig.ReadonlyRootfs}}]".to_owned(),
                name.clone(),
            ],
            needle: "[true]".to_owned(),
        },
    })
}

/// What one container claims of itself: it runs, from its image, and -- in a
/// pod -- in its pod.
fn of_the_container(config: &Config, container: &Container) -> Vec<Expectation> {
    let name = &container.name.value;
    let unit = quoted(&format!("{name}.service"));
    let named = quoted(name);
    let image = podman_name(&container.image.value);
    let mut out = vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {unit}"),
                mends: super::started(&unit),
            },
            id: format!("containers:runs/{name}"),
            level: Level::Three,
            origin: Origin::declared("containers.name", container.name.defined.line()),
            check: Check::CommandOutputContains {
                argv: vec![
                    "podman".to_owned(),
                    "container".to_owned(),
                    "inspect".to_owned(),
                    "--format".to_owned(),
                    "{{.State.Running}}".to_owned(),
                    name.clone(),
                ],
                needle: "true".to_owned(),
            },
        },
        // What it says, in the journal (§12d): the driver Podman started it
        // with, which takes what it prints.
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::SetAtStart,
                "the log driver a container was started with: another is another start",
            ),
            id: format!("containers:journal/{name}"),
            level: Level::Two,
            origin: Origin::declared("containers.name", container.name.defined.line()),
            check: Check::CommandOutputContains {
                argv: vec![
                    "podman".to_owned(),
                    "container".to_owned(),
                    "inspect".to_owned(),
                    "--format".to_owned(),
                    "[{{.HostConfig.LogConfig.Type}}]".to_owned(),
                    name.clone(),
                ],
                needle: "[journald]".to_owned(),
            },
        },
        // From the image the build baked in, by its name, in the store Podman
        // reads and does not write.
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Data,
                "the store is the image's own, under /usr: a container from an image of \
                 another store is another container's unit, and nothing short of rewriting it \
                 makes one",
            ),
            id: format!("containers:baked/{name}"),
            level: Level::Three,
            origin: Origin::declared("containers.image", container.image.defined.line()),
            check: Check::CommandSucceeds {
                argv: shell(format!(
                    "test \"$(podman container inspect --format '{{{{.ImageName}}}}' {named})\" = \
                     {} && podman images --filter readonly=true --format \
                     '{{{{.Repository}}}}:{{{{.Tag}}}}' | grep -qx {}",
                    quoted(&image),
                    quoted(&repository_and_tag(&image)),
                )),
            },
        },
    ];
    out.extend(read_only(container));
    if let Some(pod) = &container.pod {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                Why::SetAtStart,
                "a container's pod is the namespaces it was started in: another is another start",
            ),
            id: format!("containers:in_pod/{name}"),
            level: Level::Three,
            origin: Origin::declared("containers.pod", pod.defined.line()),
            check: Check::CommandOutputContains {
                argv: vec![
                    "podman".to_owned(),
                    "ps".to_owned(),
                    format!("--filter=name=^{name}$"),
                    "--format".to_owned(),
                    "pod={{.PodName}}".to_owned(),
                ],
                needle: format!("pod={}", pod.value),
            },
        });
        // In the pod's ids, which its pod's place claims.
        out.push(ids_of(
            name,
            &format!("c={}", quoted(name)),
            config.first_id_of(container),
            Origin::declared("containers.pod", pod.defined.line()),
        ));
    }
    out
}

/// How Podman lists an image's name: repository and tag, or for an image
/// named by digest, the repository and `<none>`.
fn repository_and_tag(image: &str) -> String {
    match image.split_once('@') {
        Some((repository, _)) => format!("{repository}:<none>"),
        None => image.to_owned(),
    }
}

/// A pod runs: stopped by its unit, and started again with its containers'.
fn pod_runs(pod: &crate::schema::containers::Pod, units: &[String]) -> Expectation {
    let name = &pod.name.value;
    let quoted_units: Vec<String> = units.iter().map(|unit| quoted(unit)).collect();
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {}", quoted_units[0]),
            mends: super::started(&quoted_units.join(" ")),
        },
        id: format!("pods:runs/{name}"),
        level: Level::Three,
        origin: Origin::declared("pods.name", pod.name.defined.line()),
        // Its infra container runs, which holds the pod's namespaces: asked
        // of the containers' listing, as `podman pod ps` -- measured -- waits
        // on the pods' states and does not answer.
        check: Check::CommandOutputContains {
            argv: vec![
                "podman".to_owned(),
                "ps".to_owned(),
                format!("--filter=pod={name}"),
                "--filter=status=running".to_owned(),
                "--format".to_owned(),
                "infra={{.IsInfra}}".to_owned(),
            ],
            needle: "infra=true".to_owned(),
        },
    }
}

/// A container's processes run as its range of the machine's ids: its root
/// is the range's first (Q-259). `found` sets `c` to the container.
fn ids_of(name: &str, found: &str, first: u32, origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Data,
            "the store's copy of the image is written in this range: a container in another \
             would find its files nobody's, and Podman would not start it from them",
        ),
        id: format!("containers:ids/{name}"),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: shell(format!(
                "{found} && pid=$(podman container inspect --format '{{{{.State.Pid}}}}' \"$c\") \
                 && test \"$(awk 'NR == 1 {{ print $1, $2, $3 }}' /proc/$pid/uid_map)\" = '0 \
                 {first} {IDS}'"
            )),
        },
    }
}

/// What a container in no pod, or a pod, claims of where it is: at its
/// address on its network, asking the machine's resolver, in its ids -- and,
/// on a port, reached as a site from the networks it names alone.
fn placed(config: &Config, place: &Placed<'_>) -> Vec<Expectation> {
    let fields = fields(place.served.runs);
    let name = &place.served.name.value;
    // The container that answers for a pod is its infra container, which
    // Podman names after the pod's id: asked of the containers' listing.
    let found = match place.served.runs {
        Runs::Pod => format!(
            "c=$(podman ps --filter pod={name} --format '{{{{.ID}}}} {{{{.IsInfra}}}}' | awk \
             '$2 == \"true\" {{ print $1 }}') && test -n \"$c\""
        ),
        Runs::Container | Runs::App => format!("c={}", quoted(name)),
    };
    let mut out = Vec::new();
    let origin_of_address = place.written.map_or_else(
        || Origin::declared(fields.name, place.served.name.defined.line()),
        |written| Origin::declared(fields.address, written.defined.line()),
    );
    // The hardware address with it: the one the address gives, the same at
    // every start, which the machine reaches it again at.
    if let (Some(address), Some(hardware)) = (place.address_text(), place.hardware_text()) {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                Why::SetAtStart,
                "the address is the container's network namespace's, given when it starts: \
                 another is another start",
            ),
            id: format!("containers:address/{name}"),
            level: Level::Three,
            origin: origin_of_address,
            check: Check::CommandSucceeds {
                argv: shell(format!(
                    "{found} && podman container inspect --format \
                     '{{{{range .NetworkSettings.Networks}}}}{{{{.IPAddress}}}} \
                     {{{{.MacAddress}}}} {{{{end}}}}' \"$c\" | grep -qwF {}",
                    quoted(&format!("{address} {hardware}"))
                )),
            },
        });
    }
    if let Some(machine) = machine_on(config, &place.network.value) {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                Why::SetAtStart,
                "the resolver is written into the container's own files when it starts",
            ),
            id: format!("containers:resolver/{name}"),
            level: Level::Three,
            origin: Origin::declared(fields.network, place.network.defined.line()),
            check: Check::CommandSucceeds {
                argv: shell(format!(
                    "{found} && grep -qx {} \"$(podman container inspect --format \
                     '{{{{.ResolvConfPath}}}}' \"$c\")\"",
                    quoted(&format!("nameserver {machine}"))
                )),
            },
        });
    }
    out.push(ids_of(
        name,
        &found,
        place.first_id,
        Origin::declared(fields.name, place.served.name.defined.line()),
    ));
    if let Some(port) = place.served.port {
        out.extend(reached(config, &place.served, &fields, port));
    }
    out
}

/// The machine's own address on a network, as the file writes it.
fn machine_on(config: &Config, network: &str) -> Option<String> {
    config
        .networks
        .iter()
        .find(|declared| declared.name.value == network)
        .and_then(|declared| crate::schema::networks::parse_cidr(&declared.address.value))
        .map(|([a, b, c, d], _)| format!("{a}.{b}.{c}.{d}"))
}

/// Its reachability: for a site, 443 from the networks it names, where Caddy
/// answers for it, and from a network no site may be reached from, nothing;
/// for a port forwarded to it (Q-219), its own port from the networks it
/// names, at the machine's address there, and from every other, nothing --
/// where nothing else is reached on that port there.
fn reached(
    config: &Config,
    served: &Served<'_>,
    fields: &Fields,
    port: &crate::schema::Spanned<u16>,
) -> Vec<Expectation> {
    let name = &served.name.value;
    let sited = config.sited();
    let asked = if served.site() { 443 } else { port.value };
    let closed = |from: &str| {
        if served.site() {
            !sited.contains(&from)
        } else {
            !held_elsewhere(config, served, from, port.value)
        }
    };
    let mut out = Vec::new();
    for network in config.hosts_networks() {
        let from = &network.name.value;
        let naming = served
            .reachable_from
            .iter()
            .find(|naming| naming.value == *from)
            .map(|naming| Origin::declared(fields.reachable_from, naming.defined.line()))
            .or_else(|| {
                network.marked_public()?;
                config
                    .exposed(served)
                    .map(|exposed| Origin::declared(fields.exposure, exposed.defined.line()))
            });
        if let Some(naming) = naming {
            out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("containers:reachable/{name}/from/{from}"),
                level: Level::Four,
                origin: naming,
                check: Check::PortReachableFrom {
                    network: from.clone(),
                    on: from.clone(),
                    port: Port::tcp(asked),
                },
            });
        } else if closed(from) {
            out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("containers:closed/{name}/from/{from}"),
                level: Level::Four,
                origin: Origin::declared(fields.port, port.defined.line()),
                check: Check::PortNotReachableFrom {
                    network: from.clone(),
                    on: from.clone(),
                    port: Port::tcp(asked),
                },
            });
        }
    }
    out
}

/// Whether something other than `served` is reached on `port` from
/// `network`: what the machine answers on there itself, an app's port, or
/// another container's or pod's forwarded there -- so that the port being
/// closed to `served` is not what is asked.
fn held_elsewhere(config: &Config, served: &Served<'_>, network: &str, port: u16) -> bool {
    let machine = match port {
        22 => config.ssh.as_ref().is_some_and(|ssh| {
            ssh.reachable_from
                .value
                .iter()
                .any(|from| from.value == network)
        }),
        53 => config.networks.iter().any(|declared| {
            declared.name.value == network && declared.role.value == crate::schema::Role::Provider
        }),
        80 | 443 => config.sited().contains(&network),
        _ => false,
    };
    machine
        || config.served().iter().any(|other| {
            !other.site()
                && other.name.value != served.name.value
                && other.port.is_some_and(|theirs| theirs.value == port)
                && config.reaching(other).contains(&network)
        })
}

/// A container network's bridge, which Podman makes, has the machine's
/// address on it -- what Caddy and each container's resolver reach it at.
fn bridged(config: &Config, network: &str) -> Vec<Expectation> {
    let Some(declared) = config
        .networks
        .iter()
        .find(|declared| declared.name.value == network)
    else {
        return Vec::new();
    };
    let address = &declared.address.value;
    vec![Expectation {
        breaker: Breaker::Commands {
            breaks: format!("ip address flush dev {}", quoted(network)),
            mends: format!("ip address add {} dev {}", quoted(address), quoted(network)),
        },
        id: format!("containers:bridge/{network}"),
        level: Level::Three,
        origin: Origin::placed("networks.address", &declared.address),
        check: Check::CommandOutputContains {
            argv: vec![
                "ip".to_owned(),
                "-4".to_owned(),
                "-o".to_owned(),
                "address".to_owned(),
                "show".to_owned(),
                "dev".to_owned(),
                network.to_owned(),
            ],
            needle: format!(" inet {address} "),
        },
    }]
}

/// Netavark's DHCP proxy is off, the socket that would start it too: Debian
/// enables both, for a macvlan network that takes its addresses by DHCP,
/// and a network atomos makes is a bridge whose addresses are written
/// (measurement 0056). Asked of systemd, which starts either.
fn no_dhcp_proxy(first: &Container) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: "systemctl start netavark-dhcp-proxy.socket".to_owned(),
            mends: "systemctl stop netavark-dhcp-proxy.socket".to_owned(),
        },
        id: "containers:no_dhcp_proxy".to_owned(),
        level: Level::Three,
        origin: Origin::declared("containers.name", first.name.defined.line()),
        check: Check::CommandSucceeds {
            argv: shell(
                "for unit in netavark-dhcp-proxy.socket netavark-dhcp-proxy.service; do \
                 systemctl is-active --quiet \"$unit\" && exit 1; \
                 systemctl is-enabled --quiet \"$unit\" && exit 1; \
                 done; exit 0"
                    .to_owned(),
            ),
        },
    }
}

/// Nothing was fetched at boot: Podman's own store, which it writes, holds
/// no image -- every image is the baked store's (Q-142) -- but the one Podman
/// builds itself for a pod's infra container, from the `catatonit` the image
/// has, which nothing fetches.
fn fetched_nothing(first: &Container) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: "tar -C /etc -c hostname | podman image import - localhost/atomos-broken"
                .to_owned(),
            mends: "podman image rm localhost/atomos-broken".to_owned(),
        },
        id: "containers:fetched_nothing".to_owned(),
        level: Level::Three,
        origin: Origin::declared("containers.image", first.image.defined.line()),
        check: Check::CommandSucceeds {
            argv: shell(
                "test -z \"$(podman images --filter readonly=false --format '{{.Repository}}' \
                 | grep -vx localhost/podman-pause)\""
                    .to_owned(),
            ),
        },
    }
}

/// The address a test's own device takes on the container network
/// `network`: the highest host address the configuration gives nobody --
/// neither the machine, the network's gateway, nor a container or a pod --
/// where a test stands on the network, as a container does, to ask what
/// crosses from it and into it. None where the network has no room.
pub(super) fn set_aside(config: &Config, network: &str) -> Option<String> {
    use crate::schema::networks::{mask, parse_cidr};
    let declared = config
        .networks
        .iter()
        .find(|declared| declared.name.value == network)?;
    let (octets, prefix) = parse_cidr(&declared.address.value)?;
    if prefix > 30 {
        return None;
    }
    let machine = u32::from_be_bytes(octets);
    let base = machine & mask(prefix);
    let broadcast = base | !mask(prefix);
    let held: Vec<u32> = config
        .placed()
        .iter()
        .filter(|place| place.network.value == network)
        .filter_map(|place| place.address.map(u32::from_be_bytes))
        .collect();
    ((base + 1)..broadcast)
        .rev()
        .find(|candidate| *candidate != machine && !held.contains(candidate))
        .map(|free| std::net::Ipv4Addr::from(free).to_string())
}

#[cfg(test)]
mod tests {
    use super::{derive, set_aside};
    use crate::schema::Config;

    /// A container on `network`, declared as `networks` says, read as
    /// written -- before level one refuses what it refuses.
    fn read(networks: &str) -> Config {
        serde_saphyr::from_str(&format!(
            "name: gw\n{networks}containers:\n  - name: whoami\n    image: \
             docker.io/traefik/whoami:v1.10\n    network: pods\n"
        ))
        .expect("a configuration")
    }

    #[test]
    fn a_container_network_without_an_address_or_room_claims_no_more_than_it_has() {
        // Undeclared: no bridge to claim. No address to parse: no resolver
        // at it, and none for the container. No host address: none for the
        // container either. And on none of them does the test stand.
        for (networks, claimed) in [
            ("", &[][..]),
            (
                "networks:\n  - name: pods\n    role: provider\n    address: dhcp\n",
                &["containers:bridge/pods"][..],
            ),
            (
                "networks:\n  - name: pods\n    role: provider\n    address: 10.88.0.0/31\n",
                &["containers:resolver/whoami", "containers:bridge/pods"][..],
            ),
        ] {
            let config = read(networks);
            let ids: Vec<String> = derive(&config)
                .into_iter()
                .map(|claim| claim.id)
                .filter(|id| {
                    ["bridge/", "address/", "resolver/"]
                        .iter()
                        .any(|kind| id.contains(kind))
                })
                .collect();
            assert_eq!(ids, claimed, "{networks:?}");
            assert_eq!(set_aside(&config, "pods"), None, "{networks:?}");
        }
    }
}
