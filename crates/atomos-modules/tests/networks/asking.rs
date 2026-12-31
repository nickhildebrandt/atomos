// SPDX-License-Identifier: Apache-2.0

//! The machine's own name resolution: where each kind of machine asks about
//! names, as Q-053 decides it, said alike by every place that decides it.

use atomos_modulekit::rootfs::Rootfs;

use super::common;
use super::common::files::text;
use super::common::sandboxes::Nothing;
use super::{GATEWAY, PROJECT, RESOLVER};

/// Where a machine asks about names, as Q-053 decides it for each kind of
/// machine ([`atomos_config::schema::Config::resolution`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asks {
    /// Its own resolver, on the loopback.
    Itself,
    /// What its networks name: a server's, a session's or -- the resolver its
    /// profile is told -- its network's provider's.
    Told(Option<&'static str>),
    /// Nobody: nothing names it a resolver.
    Nobody,
}

/// A machine of the test, assembled, and its image built.
type Case = fn() -> (atomos_config::schema::Config, Rootfs);

/// `source`, `gw`'s file in the project whose blocks are `blocks`,
/// assembled, and its image built.
fn assembled_and_built(blocks: &str, source: &str) -> (atomos_config::schema::Config, Rootfs) {
    let config = common::on(blocks, source);
    let image = common::build_config(&config, &Nothing);
    (config, image)
}

/// A server behind somebody else's router: its address written on a network
/// the internet is behind, its resolvers in its `dns` block.
fn behind_a_router_with_resolvers() -> (atomos_config::schema::Config, Rootfs) {
    assembled_and_built(
        "networks:\n  - name: office\n    range: 192.168.40.0/24\n    internet: outbound\n",
        "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nnetworks:\n  - network: office\n    \
         address: 192.168.40.10\n    gateway: 192.168.40.1\n",
    )
}

/// A machine handed its address, a router and a resolver by somebody
/// else's DHCP server, its resolvers in its `dns` block.
fn handed_and_with_resolvers() -> (atomos_config::schema::Config, Rootfs) {
    assembled_and_built(
        "networks:\n  - name: office\n    internet: outbound\n",
        "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nnetworks:\n  - network: office\n",
    )
}

/// A machine with a fixed address on a network nobody here runs, none its
/// way out, and no `dns` block.
fn fixed_and_told_nothing() -> (atomos_config::schema::Config, Rootfs) {
    assembled_and_built(
        "networks:\n  - name: office\n    range: 192.168.40.0/24\n    internet: none\n",
        "networks:\n  - network: office\n    address: 192.168.40.10\n",
    )
}

/// A machine that dials its way out.
fn dials_its_uplink() -> (atomos_config::schema::Config, Rootfs) {
    assembled_and_built(
        "networks:\n  - name: uplink\n    internet: exposed\n",
        "networks:\n  - network: uplink\n    pppoe:\n      username: someone\n      \
         password: vault:pppoe\nvault:\n  unlock: passphrase\n",
    )
}

/// What each place that decides where a machine asks about names says of
/// it, read from its image and its configuration.
struct Said {
    /// `/etc/resolv.conf`, where it is a file of the machine's own.
    file: Option<String>,
    /// Whether `/etc/resolv.conf` is a link to what NetworkManager writes.
    linked: bool,
    /// Unbound's configuration, where the machine has one.
    unbound: Option<String>,
    /// NetworkManager's own settings.
    backend: String,
    /// The resolver each network's profile names.
    profiles: Vec<String>,
    /// The decision `atomos validate` prints about the resolver.
    resolver: String,
    /// The claims the image carries, by their ids.
    claims: Vec<String>,
}

impl Said {
    /// What `config`'s places say, `image` its image.
    fn of(config: &atomos_config::schema::Config, image: &Rootfs) -> Self {
        let read = |path: &str| {
            image
                .read(path)
                .map(|text| String::from_utf8_lossy(text).into_owned())
        };
        Self {
            file: read("/etc/resolv.conf"),
            linked: matches!(
                image.entry("/etc/resolv.conf").map(|entry| &entry.content),
                Some(atomos_modulekit::rootfs::Content::Symlink(target))
                    if target == "../run/NetworkManager/resolv.conf"
            ),
            unbound: read(RESOLVER),
            backend: text(image, "/etc/NetworkManager/conf.d/90-atomos.conf"),
            profiles: config
                .networks
                .iter()
                .filter_map(|network| config.profile_resolver(network))
                .map(str::to_owned)
                .collect(),
            resolver: atomos_config::decisions::derive(config)
                .into_iter()
                .find(|decision| decision.about == "resolver")
                .map_or_default(|decision| decision.decided),
            claims: atomos_config::expectations::derive(config)
                .into_iter()
                .map(|claim| String::from(claim.id))
                .collect(),
        }
    }

    /// Whether the image carries the claim `id`.
    fn claims(&self, id: &str) -> bool {
        self.claims.iter().any(|claim| claim == id)
    }
}

/// The kinds of machine Q-053 tells apart, as the owner's answer of
/// 2026-12-22 (item 11.8) amends it, each with where it asks: one that
/// provides a network, a tunnel's end among them; one with resolvers of its
/// own, at a fixed address and at one handed out; and one that only joins,
/// by DHCP, by a session, at a fixed address its project's router answers,
/// and at one with none.
fn kinds_of_machine() -> [(&'static str, Case, Asks); 8] {
    [
        (
            "a provider",
            || assembled_and_built(PROJECT, GATEWAY),
            Asks::Itself,
        ),
        // A tunnel is only ever its provider's: the project gives each
        // WireGuard network to the machine that runs it. The studio's router
        // runs one, beside its other networks.
        (
            "a tunnel's end",
            || common::example("studio/router.atomos.yaml"),
            Asks::Itself,
        ),
        (
            "a fixed address and a dns block",
            behind_a_router_with_resolvers,
            Asks::Itself,
        ),
        (
            "an address handed out and a dns block",
            handed_and_with_resolvers,
            Asks::Itself,
        ),
        (
            "dhcp",
            || {
                assembled_and_built(
                    "networks:\n  - name: office\n    internet: none\n",
                    "networks:\n  - network: office\n",
                )
            },
            Asks::Told(None),
        ),
        ("pppoe", dials_its_uplink, Asks::Told(None)),
        // The studio's file server holds the address derived from its name
        // on the servers' network, which the router runs.
        (
            "a fixed address on a network the project runs",
            || common::example("studio/files.atomos.yaml"),
            Asks::Told(Some("192.168.20.1")),
        ),
        (
            "a fixed address alone",
            fixed_and_told_nothing,
            Asks::Nobody,
        ),
    ]
}

/// That every place says `case` asks its own resolver.
fn says_it_asks_itself(case: &str, said: &Said, image: &Rootfs) {
    let Some(file) = &said.file else {
        panic!(
            "{case}: /etc/resolv.conf is no file of the machine's own: {:?}",
            image.entry("/etc/resolv.conf")
        );
    };
    assert!(file.contains("\nnameserver 127.0.0.1\n"), "{case}: {file}");
    let unbound = said.unbound.as_deref().unwrap_or_default();
    assert!(
        unbound.contains("\n    interface: 127.0.0.1\n"),
        "{case}: {unbound}"
    );
    assert!(
        said.backend.contains("\ndns=none\n"),
        "{case}: {}",
        said.backend
    );
    assert_eq!(said.profiles, Vec::<String>::new(), "{case}");
    assert_eq!(said.resolver, "this machine, on the loopback", "{case}");
    for id in [
        "dns:the_machine_asks_itself",
        "dns:resolves_through_itself",
        "hardening:confined/unbound.service",
        "hardening:running/unbound.service",
    ] {
        assert!(said.claims(id), "{case}: {id} in {:?}", said.claims);
    }
}

/// That every place says `case` runs no resolver: the file is what
/// NetworkManager writes, and no Unbound runs that nobody would ask.
fn says_it_runs_none(case: &str, said: &Said, image: &Rootfs) {
    assert!(said.linked, "{case}: {:?}", image.entry("/etc/resolv.conf"));
    assert_eq!(said.unbound, None, "{case}: a resolver nobody asks");
    assert!(
        said.backend.contains("\ndns=default\n"),
        "{case}: {}",
        said.backend
    );
    assert!(
        !said.claims("hardening:running/unbound.service"),
        "{case}: {:?}",
        said.claims
    );
}

#[test]
fn every_place_that_decides_where_a_machine_asks_gives_its_one_answer() {
    // Equivalence partitioning over the kinds of machine Q-053 tells apart
    // ([`kinds_of_machine`]). The oracle is Q-053 as the owner's answer of
    // 2026-12-22 (item 11.8) amends it -- a machine whose `dns` block names
    // its resolvers asks them through its own, whatever it provides -- and
    // never what the code says: the resolver file, the resolver
    // installed or not, the network backend's settings and the profile of
    // each network, the decision printed and the claims all say the one
    // answer.
    for (case, built, asks) in kinds_of_machine() {
        let (config, image) = built();
        let said = Said::of(&config, &image);
        match asks {
            Asks::Itself => says_it_asks_itself(case, &said, &image),
            Asks::Told(told) => {
                says_it_runs_none(case, &said, &image);
                assert_eq!(
                    said.profiles,
                    Vec::from_iter(told.map(str::to_owned)),
                    "{case}"
                );
                assert_eq!(said.resolver, "whatever the network hands out", "{case}");
                assert!(
                    said.claims("dns:the_machine_is_told_where_to_ask"),
                    "{case}"
                );
            }
            Asks::Nobody => {
                says_it_runs_none(case, &said, &image);
                assert_eq!(said.profiles, Vec::<String>::new(), "{case}");
                assert!(
                    said.resolver.starts_with("none"),
                    "{case}: {}",
                    said.resolver
                );
                assert!(said.claims("dns:the_machine_asks_nobody"), "{case}");
            }
        }
    }
}
