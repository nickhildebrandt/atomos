// SPDX-License-Identifier: Apache-2.0

//! The project's other machines as a boot of the image finds them beside
//! it: the networks they run, which the prober is a client of and is handed
//! a line each of; the addresses they are written with; their ways out,
//! where the prober stands as the world behind them -- beyond a provider the
//! test stands in front of a line one dials --; and what of their worlds the
//! world the prober stands for answers beside the image's own.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_config::expectations::wire::{NETWORKS, Network};
use atomos_config::schema::networks::Addressing;
use atomos_error::{Context as _, Error};

use super::{Neighbour, plan, switch};

/// What of the neighbours' worlds, `theirs`, the world the prober stands
/// for answers beside the image's own, `own`: their resolvers, clocks and
/// pages, the DNS threat feeds they fetch without a key, as pages (decision
/// 0089), and the router a fixed public address leaves through, where the
/// world stands on it (Q-275) -- a line each, none twice and none the
/// image's world has -- and the names of their clocks and their pages'
/// hosts, which the world's certificate is for.
pub(super) fn beside_worlds<'a>(
    own: &str,
    theirs: impl Iterator<Item = &'a str>,
) -> (String, Vec<String>) {
    use std::fmt::Write as _;
    let (mut world, mut certified) = (String::new(), Vec::new());
    let theirs: Vec<&str> = theirs.collect();
    // A neighbour's DNS threat feeds, served as pages: those whose page
    // needs no secret of its vault's -- every one but abuse.ch's keyed ones,
    // the collection's too, which the world asks no credentials of.
    let fed: Vec<String> = theirs
        .iter()
        .flat_map(|text| {
            atomos_config::expectations::wire::world_read(text)
                .map_or_else(|_| Vec::new(), |read| read.feeds)
        })
        .filter(|fed| fed.entry.is_none() || !fed.feed.keyed())
        .map(|fed| fed.page(""))
        .collect();
    for line in fed
        .iter()
        .flat_map(|page| page.lines())
        .chain(theirs.iter().flat_map(|text| text.lines()))
        .filter(|line| {
            ["resolver\t", "clock\t", "page\t", "gateway\t"]
                .iter()
                .any(|kind| line.starts_with(kind))
                && !own.lines().any(|owned| owned == *line)
        })
    {
        if !world.lines().any(|seen| seen == line) {
            let _ = writeln!(world, "{line}");
        }
        let server = line
            .strip_prefix("clock\t")
            .or_else(|| line.strip_prefix("page\t")?.split('\t').next());
        if let Some(server) = server
            && !certified.iter().any(|seen: &String| seen == server)
        {
            certified.push(server.to_owned());
        }
    }
    (world, certified)
}

/// A neighbour's way out: its line in the networks its image carries,
/// where it joins `network` -- by DHCP, at a fixed address beside the
/// router its world names (Q-275), or by a session it dials -- and the
/// internet is behind the network (Q-330): what the prober stands as the
/// world on, beyond the provider the test stands in front of a session
/// ([`provider_beside`]); with whether it is one.
///
/// # Errors
///
/// A line of `networks` that is no network, or one its form cannot write
/// again.
pub(super) fn way_out(networks: &str, network: &str) -> Result<Option<(String, bool)>, Error> {
    let found = Network::all(networks)?.into_iter().find(|it| {
        matches!(
            it,
            Network {
                name,
                role: "consumer",
                internet: "exposed" | "outbound",
                ..
            } if *name == network
        )
    });
    found
        .map(|it| {
            let dialled = it.address.parse() == Ok(Addressing::Pppoe);
            NETWORKS.write(it.columns()).map(|line| (line, dialled))
        })
        .transpose()
        .map_err(Error::from)
}

/// The provider in front of `network`, which `neighbour` dials on a way out
/// the image is not on, as the test stands one in front of the image's own
/// ([`in_front`](super::booting::in_front)): the account the neighbour's
/// world names let in with the password the neighbour's vault holds for it,
/// and the prober beyond it as the world -- so that a router that dials its
/// line goes out in the test of a machine beside it too. Its files under
/// `at`, in `provider.<network>`.
///
/// # Errors
///
/// A neighbour whose world names no provider in front of `network`, whose
/// build wrote no vault, or whose vault holds no password for it; and a
/// provider that cannot be started.
pub(super) fn provider_beside(
    neighbour: &Neighbour,
    network: &str,
    at: &Path,
) -> Result<atomos_provider_simulator::Concentrator, Error> {
    let name = &neighbour.name;
    let provider = neighbour
        .carried
        .providers
        .iter()
        .find(|provider| provider.network == network)
        .ok_or_else(|| {
            Error::message(format!(
                "{name} dials {network}, and its world names no provider"
            ))
        })?;
    let Some(copy) = &neighbour.vault else {
        return Err(Error::message(format!(
            "{name} dials {network} through a provider whose password is in a vault, and its \
             build wrote none"
        )));
    };
    let password = atomos_vault::Vault::open(&copy.written, &copy.passphrase)
        .and_then(|vault| vault.get(&provider.entry))
        .with_context(|| {
            format!(
                "the password of {name}'s provider in front of {network}, {:?} in its vault",
                provider.entry
            )
        })?;
    super::booting::in_front(
        &at.join(format!("provider.{network}")),
        &provider.account,
        password.expose_secret(),
    )
    .with_context(|| format!("standing a provider in front of {name}'s {network}"))
}

/// A neighbour's way out on `segment`, which the image is not on -- of
/// `neighbours`, those whose wires the segment's ports name, from the first
/// machine beside the image --: where the prober stands as the world behind
/// it, the neighbour's line of it, whether the neighbour dials it
/// ([`way_out`]), and the neighbour.
///
/// # Errors
///
/// A neighbour's networks file with a line that is no network, said with
/// the neighbour's name.
pub(super) fn way_out_on<'n>(
    neighbours: &'n [Neighbour],
    segment: &plan::Segment,
) -> Result<Option<(String, bool, &'n Neighbour)>, Error> {
    for (machine, _) in &segment.ports {
        let neighbour = &neighbours[machine - 1];
        let found = way_out(&neighbour.carried.networks, &segment.name)
            .map_err(|why| Error::message(format!("{}: its networks, {why}", neighbour.name)))?;
        if let Some((line, dialled)) = found {
            return Ok(Some((line, dialled, neighbour)));
        }
    }
    Ok(None)
}

/// What stands beyond a neighbour's way out on `segment`, which the image
/// is not on ([`way_out_on`]): the world behind it, its line as the prober
/// stands for it, and the provider the test stands in front of a line the
/// neighbour dials ([`provider_beside`]), its files under `at`.
///
/// # Errors
///
/// As [`way_out_on`] and [`provider_beside`].
pub(super) fn world_beyond(
    neighbours: &[Neighbour],
    segment: &plan::Segment,
    at: &Path,
) -> Result<
    (
        Option<String>,
        Option<atomos_provider_simulator::Concentrator>,
    ),
    Error,
> {
    Ok(match way_out_on(neighbours, segment)? {
        Some((line, true, dialling)) => (
            Some(line),
            Some(provider_beside(dialling, &segment.name, at)?),
        ),
        found => (found.map(|(line, ..)| line), None),
    })
}

/// The networks the image joins on its `wires` that one of `neighbours`
/// runs, as the prober is handed them ([`handed_beside`]): the image found
/// there by `found_by`, its name -- or, none, by its card --; another
/// device of its class beside it on its wires of `all`, every machine's
/// wires, the image's first and the neighbours' in their order; each
/// network's router and the addresses the other neighbours are written
/// with there.
///
/// # Errors
///
/// A neighbour's networks file with a line that is no network.
pub(super) fn provided_beside(
    neighbours: &[Neighbour],
    (wires, found_by): (&[plan::Wire], Option<&str>),
    all: &[(&str, Vec<plan::Wire>)],
) -> Result<String, Error> {
    let another = neighbours
        .iter()
        .position(|neighbour| neighbour.another)
        .and_then(|index| all.get(index + 1))
        .map(|(_, wires)| wires.as_slice());
    let theirs = (&run_beside(neighbours)?, &taken_beside(neighbours)?);
    Ok(handed_beside(wires, found_by, another, theirs))
}

/// Where the prober's card stands as the world on a neighbour's way out:
/// beyond the provider in front of a session the neighbour dials, else on
/// the segment's switch, its port `prober`.
///
/// # Errors
///
/// A provider that stands for no world beyond it.
pub(super) fn world_end(
    provider: Option<&atomos_provider_simulator::Concentrator>,
    switch: &switch::Switch,
    prober: usize,
) -> Result<atomos_qemu::machine::Network, Error> {
    match provider {
        Some(provider) => provider.beyond().cloned().ok_or_else(|| {
            Error::message("the provider in front of a neighbour stands for no world")
        }),
        None => Ok(switch.network(prober)),
    }
}

/// The networks the machines `neighbours` run -- each a provider's in the
/// networks its image carries -- which are theirs, never the world's: each
/// with the row of it in its provider's networks, which says the provider's
/// address there and the range it hands out.
///
/// # Errors
///
/// A neighbour's networks file with a line that is no network, said with
/// the neighbour's name and the line's number.
pub(super) fn run_beside(neighbours: &[Neighbour]) -> Result<BTreeMap<&str, Network<'_>>, Error> {
    let mut run = BTreeMap::new();
    for neighbour in neighbours {
        let networks = Network::all(&neighbour.carried.networks)
            .map_err(|why| Error::message(format!("{}: its networks, {why}", neighbour.name)))?;
        run.extend(
            networks
                .into_iter()
                .filter(|it| it.role == "provider")
                .map(|it| (it.name, it)),
        );
    }
    Ok(run)
}

/// The addresses the machines `neighbours` are written with on the networks
/// they join and do not run, by network: where the prober stands beside the
/// machine under test with an address of its own, none of theirs.
///
/// # Errors
///
/// A neighbour's networks file with a line that is no network, said with
/// the neighbour's name and the line's number.
pub(super) fn taken_beside(
    neighbours: &[Neighbour],
) -> Result<BTreeMap<&str, Vec<std::net::Ipv4Addr>>, Error> {
    let mut taken: BTreeMap<&str, Vec<std::net::Ipv4Addr>> = BTreeMap::new();
    for neighbour in neighbours {
        let networks = Network::all(&neighbour.carried.networks)
            .map_err(|why| Error::message(format!("{}: its networks, {why}", neighbour.name)))?;
        for it in networks.into_iter().filter(|it| it.role != "provider") {
            if let Ok(Addressing::Fixed(fixed)) = it.address.parse() {
                taken.entry(it.name).or_default().push(fixed.host());
            }
        }
    }
    Ok(taken)
}

/// The networks the image joins on `wires` that a neighbour runs, `theirs`
/// ([`run_beside`]), as the prober is handed them (docs/boot/testd.md, "On a
/// network another machine of the project runs"), a line each: the network;
/// the image's name, `found_by` -- or, for a class's device, whose name it
/// makes at boot, its card on the wire --; the card on the same network of
/// another device of its class booted beside it, on `another`'s wires, or
/// `-`; the neighbour's address there and the range it hands out or `-`, as
/// its networks say them; and the addresses the other neighbours are
/// written with there, `taken` ([`taken_beside`]), a comma between, or `-`.
fn handed_beside(
    wires: &[plan::Wire],
    found_by: Option<&str>,
    another: Option<&[plan::Wire]>,
    (theirs, taken): (
        &BTreeMap<&str, Network<'_>>,
        &BTreeMap<&str, Vec<std::net::Ipv4Addr>>,
    ),
) -> String {
    use std::fmt::Write as _;
    let mut provided = String::new();
    for wire in wires {
        for (network, _) in &wire.carries {
            let Some(router) = theirs.get(network.as_str()) else {
                continue;
            };
            let card = another
                .and_then(|wires| {
                    wires
                        .iter()
                        .find(|wire| wire.carries.iter().any(|(on, _)| on == network))
                })
                .map_or("-", |wire| wire.card.as_str());
            let others = taken.get(network.as_str()).map_or_else(
                || "-".to_owned(),
                |taken| {
                    let each: Vec<String> = taken.iter().map(ToString::to_string).collect();
                    each.join(",")
                },
            );
            let _ = writeln!(
                provided,
                "{network}\t{}\t{card}\t{}\t{}\t{others}",
                found_by.unwrap_or(&wire.card),
                router.address,
                router.range
            );
        }
    }
    provided
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_secret::{Buffer, SecretBox};

    /// The router `gw01` of a project at `at`, which dials `external`
    /// through a provider that lets `ISP-user-12345` in with the password
    /// its vault holds as `pppoe-isp`.
    fn dialling(at: &Path) -> super::Neighbour {
        let mut gw01 =
            crate::testing::tests::a_machine_beside(&at.join("gw01"), &at.join("keys"), "gw01");
        gw01.carried.providers = vec![atomos_config::expectations::wire::Provider {
            network: "external".to_owned(),
            account: "ISP-user-12345".to_owned(),
            entry: "pppoe-isp".to_owned(),
        }];
        let passphrase: SecretBox<str> = SecretBox::from(String::from("gw01's own"));
        let mut vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        vault
            .put("pppoe-isp", &Buffer::from(&b"the line's password"[..]))
            .expect("kept");
        gw01.vault = Some(super::super::VaultCopy::new(
            vault.written().expect("written"),
            passphrase,
        ));
        gw01
    }

    #[test]
    fn a_neighbour_s_way_out_is_a_network_the_internet_is_behind_that_it_joins() {
        let networks = "lan\tprovider\t192.168.42.1/24\t42\t-\t-\t52:54:00:00:42:03\ttagged\t-\t-\n\
                        fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t1\n\
                        dsl\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:41:02\tuntagged\t-\t2\n\
                        office\tconsumer\tdhcp\t-\t-\t-\t52:54:00:00:41:03\tuntagged\t-\t-\n";
        let line = |network: &str| super::way_out(networks, network).expect("networks");
        assert_eq!(
            line("fibre"),
            networks.lines().nth(1).map(|it| (it.to_owned(), false)),
            "joined by DHCP"
        );
        // A session it dials too, beyond the provider stood in front of it.
        assert_eq!(
            line("dsl"),
            networks.lines().nth(2).map(|it| (it.to_owned(), true)),
            "dialled"
        );
        // A network the internet is not behind is no way out; a network it
        // runs neither.
        for network in ["office", "lan", "lte"] {
            assert_eq!(
                super::way_out(networks, network).expect("networks"),
                None,
                "{network}"
            );
        }
    }

    /// Verifies: REQ-TEST-901. Technique: partition. Oracle: specification.
    ///
    /// A neighbour's dialled way out is stood in front of as the image's
    /// own is (Q-157): the account its world names, the password its vault
    /// holds, and the prober beyond as the world; refused, naming what is
    /// missing, where its world names no provider there, its build wrote no
    /// vault, or its vault holds no password for it.
    #[test]
    fn a_provider_is_stood_in_front_of_a_neighbour_s_dialled_way_out_with_its_vault_s_password() {
        let directory = crate::testing::tests::a_project_s_directory(&["gw01"]);
        let at = directory.path();
        let refused = |neighbour: &super::Neighbour, network: &str| {
            atomos_error::said(
                super::provider_beside(neighbour, network, at)
                    .expect_err("refused")
                    .as_ref(),
            )
        };
        let mut gw01 = dialling(at);
        // A provider whose password its vault does not hold.
        gw01.carried.providers[0].entry = "elsewhere".to_owned();
        let unheld = refused(&gw01, "external");
        assert!(
            unheld.starts_with(
                "the password of gw01's provider in front of external, \"elsewhere\" in its \
                 vault: "
            ),
            "{unheld}"
        );
        gw01.carried.providers[0].entry = "pppoe-isp".to_owned();
        let provider = super::provider_beside(&gw01, "external", at).expect("stood in front");
        assert!(at.join("provider.external").is_dir());
        let provider = &provider;
        let switch = super::switch::Switch::start(
            at,
            "external",
            &[super::switch::Port::Card],
            std::sync::Arc::default(),
        )
        .expect("a switch");
        assert_eq!(
            super::world_end(Some(provider), &switch, 0).expect("beyond it"),
            provider.beyond().cloned().expect("a world beyond")
        );
        assert_eq!(
            super::world_end(None, &switch, 0).expect("the switch's"),
            switch.network(0)
        );
        std::fs::create_dir(at.join("worldless")).expect("the provider's directory");
        let worldless = atomos_provider_simulator::Concentrator::start(
            &at.join("worldless"),
            atomos_provider_simulator::Terms {
                account: "home".to_owned(),
                password: SecretBox::new(Box::from(b"its password".as_slice())),
                proof: atomos_provider_simulator::Proof::Pap,
                beyond: false,
            },
        )
        .expect("a provider");
        assert_eq!(
            super::world_end(Some(&worldless), &switch, 0)
                .expect_err("no world")
                .to_string(),
            "the provider in front of a neighbour stands for no world"
        );
        assert_eq!(
            refused(&gw01, "dsl"),
            "gw01 dials dsl, and its world names no provider"
        );
        gw01.vault = None;
        assert_eq!(
            refused(&gw01, "external"),
            "gw01 dials external through a provider whose password is in a vault, and its build \
             wrote none"
        );
    }

    /// Verifies: REQ-TEST-901. Technique: partition. Oracle: specification.
    ///
    /// What each provider saw is kept beside the machines' logs -- a
    /// neighbour's by its name, the image's own by their places -- and a
    /// provider whose files cannot be laid is refused, saying why.
    #[test]
    fn what_each_provider_saw_is_kept_and_one_that_cannot_be_laid_is_refused() {
        let directory = crate::testing::tests::a_project_s_directory(&["gw01"]);
        let at = directory.path();
        let gw01 = dialling(at);
        std::fs::write(at.join("a-run"), "").expect("written");
        let unlaid = super::provider_beside(&gw01, "external", &at.join("a-run"))
            .expect_err("no directory under a file");
        assert!(
            atomos_error::said(unlaid.as_ref())
                .starts_with("standing a provider in front of gw01's external: creating "),
            "{}",
            atomos_error::said(unlaid.as_ref())
        );
        let unlaid = super::super::booting::in_front(&at.join("a-run/provider"), "home", b"pw")
            .expect_err("no directory under a file");
        let why = atomos_error::said(unlaid.as_ref());
        assert!(why.starts_with("creating "), "{why}");
        let stood = |under: &str| {
            super::provider_beside(&gw01, "external", &at.join(under)).expect("stood")
        };
        let theirs = [("provider.external".to_owned(), stood("theirs"))];
        let own = [(0, stood("own"))];
        super::super::booting::kept_seen(at, &own, &theirs);
        for (log, provider) in [
            ("provider.external", &theirs[0].1),
            ("provider0", &own[0].1),
        ] {
            assert_eq!(
                std::fs::read_to_string(at.join(format!("{log}.log"))).expect("kept"),
                provider.seen().join("\n"),
                "{log}"
            );
        }
    }

    /// Verifies: REQ-TEST-901. Technique: partition. Oracle: specification.
    ///
    /// On a segment the image is not on, the world stands behind the first
    /// neighbour on it whose way out the segment is: beyond a provider
    /// stood in front of a line it dials, on the segment's switch where it
    /// joins by DHCP; a segment it runs, or one of a neighbour that is not
    /// on it, has no world; a wrong line is said with its machine.
    #[test]
    fn the_world_stands_behind_a_neighbour_s_way_out_beyond_a_provider_where_it_dials_it() {
        let directory = crate::testing::tests::a_project_s_directory(&["gw01", "desk"]);
        let at = directory.path();
        let keys = at.join("keys");
        let mut gw01 = dialling(at);
        let desk = crate::testing::tests::a_machine_beside(&at.join("desk"), &keys, "desk");
        gw01.carried.networks = "lan\tprovider\t192.168.42.1/24\t-\t-\t-\t-\t-\t-\t-\n\
                                 external\tconsumer\tpppoe\t-\texposed\t-\t-\t-\t-\t1\n\
                                 fibre\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t2\n"
            .to_owned();
        // The desk first on each segment, gw01 after it.
        let neighbours = [desk, gw01];
        let segment = |name: &str| super::plan::Segment {
            name: name.to_owned(),
            carries: vec![(name.to_owned(), false)],
            ports: vec![(1, 0), (2, 0)],
            prober: "52:54:00:0a:00:09".to_owned(),
        };
        let lines: Vec<&str> = neighbours[1].carried.networks.lines().collect();
        let (line, provider) =
            super::world_beyond(&neighbours, &segment("external"), at).expect("stood");
        assert_eq!(line.as_deref(), Some(lines[1]));
        let provider = provider.expect("a provider in front of the line gw01 dials");
        assert!(provider.beyond().is_some(), "the prober beyond it");
        assert!(at.join("provider.external").is_dir());
        let (line, provider) =
            super::world_beyond(&neighbours, &segment("fibre"), at).expect("stood");
        assert_eq!(line.as_deref(), Some(lines[2]));
        assert!(provider.is_none(), "joined by DHCP: no provider");
        for (name, on) in [
            ("lan", segment("lan")),
            ("external", {
                let mut desk_alone = segment("external");
                desk_alone.ports = vec![(1, 0)];
                desk_alone
            }),
        ] {
            let (line, provider) = super::world_beyond(&neighbours, &on, at).expect("read");
            assert!(line.is_none() && provider.is_none(), "{name}");
        }
        let mut wrong = neighbours;
        wrong[1].carried.networks.push_str("lte\tconsumer\tdhcp\n");
        let refused = super::world_beyond(&wrong, &segment("fibre"), at).expect_err("wrong");
        assert_eq!(
            refused.to_string(),
            "gw01: its networks, line 4 has no column `vlan`: write it, a tab before it"
        );
    }

    /// Verifies: REQ-TEST-899. Technique: partition. Oracle: specification.
    ///
    /// The image's networks a neighbour runs, as the prober is handed them
    /// from what the test boots: the image by its name, or a class's device
    /// by its card with another of its class beside it on the same network;
    /// each with its router, its pool and the address another machine is
    /// written with there; a neighbour's wrong line said.
    #[test]
    fn the_prober_is_handed_the_networks_run_beside_from_the_machines_the_test_boots() {
        let directory = crate::testing::tests::a_project_s_directory(&["gw", "desk", "nas"]);
        let at = directory.path();
        let keys = at.join("keys");
        let mut gw = crate::testing::tests::a_machine_beside(&at.join("gw"), &keys, "gw");
        let mut desk = crate::testing::tests::a_machine_beside(&at.join("desk"), &keys, "desk");
        let mut nas = crate::testing::tests::a_machine_beside(&at.join("nas"), &keys, "nas");
        gw.carried.networks = "lan\tprovider\t192.168.42.1/24\t-\t-\t\
                               192.168.42.100-192.168.42.200\t-\t-\t-\t-\n"
            .to_owned();
        nas.carried.networks = "lan\tconsumer\t192.168.42.7/24\t-\t-\t-\t-\t-\t-\t-\n".to_owned();
        desk.another = true;
        let wire = |card: &str| super::plan::Wire {
            placed: super::plan::Placed::Anywhere,
            card: card.to_owned(),
            prober: "52:54:00:a1:00:00".to_owned(),
            carries: vec![("lan".to_owned(), false)],
        };
        let image = vec![wire("52:54:00:0a:00:05")];
        let all = [
            ("image", image.clone()),
            ("gw", vec![wire("52:54:00:0a:00:01")]),
            ("desk", vec![wire("52:54:00:0a:00:06")]),
            ("nas", vec![wire("52:54:00:0a:00:07")]),
        ];
        let mut neighbours = [gw, desk, nas];
        assert_eq!(
            super::provided_beside(&neighbours, (&image, None), &all).expect("handed"),
            "lan\t52:54:00:0a:00:05\t52:54:00:0a:00:06\t192.168.42.1/24\t\
             192.168.42.100-192.168.42.200\t192.168.42.7\n"
        );
        neighbours[1].another = false;
        assert_eq!(
            super::provided_beside(&neighbours, (&image, Some("files")), &all).expect("handed"),
            "lan\tfiles\t-\t192.168.42.1/24\t192.168.42.100-192.168.42.200\t192.168.42.7\n"
        );
        neighbours[2]
            .carried
            .networks
            .push_str("lte\tconsumer\tdhcp\n");
        let refused =
            super::provided_beside(&neighbours, (&image, None), &all).expect_err("a wrong line");
        assert_eq!(
            refused.to_string(),
            "nas: its networks, line 2 has no column `vlan`: write it, a tab before it"
        );
    }

    /// Verifies: REQ-CI-6087. Technique: partition over the machines beside
    /// the image -- none, one whose networks file reads, one with a line of
    /// another form. Oracle: specification (docs/boot/testd.md, "The
    /// networks beside it": a provider's network is the machine's own; a
    /// line of another form is said with its machine and number, never
    /// passed over).
    #[test]
    fn the_networks_beside_it_are_those_its_neighbours_run_and_a_wrong_line_is_said() {
        let directory = crate::testing::tests::a_project_s_directory(&["db2"]);
        let at = directory.path();
        let mut neighbour =
            crate::testing::tests::a_machine_beside(&at.join("db2"), &at.join("keys"), "db2");
        assert!(super::run_beside(&[]).expect("none beside").is_empty());
        assert!(super::taken_beside(&[]).expect("none beside").is_empty());
        neighbour.carried.networks = "lan\tprovider\t192.168.42.1/24\t-\t-\t\
                                      192.168.42.100-192.168.42.200\t-\t-\t-\t-\n\
                                      fibre\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t1\n\
                                      admin\tconsumer\t10.0.0.7/24\t-\t-\t-\t-\t-\t-\t-\n"
            .to_owned();
        let run = super::run_beside(std::slice::from_ref(&neighbour)).expect("read");
        assert_eq!(run.keys().copied().collect::<Vec<_>>(), ["lan"]);
        // With its provider's address there and the range it hands out.
        assert_eq!(
            (run["lan"].address, run["lan"].range),
            ("192.168.42.1/24", "192.168.42.100-192.168.42.200")
        );
        // Its address on a network it joins written, the one it runs and
        // the one it is handed an address on not.
        let taken = super::taken_beside(std::slice::from_ref(&neighbour)).expect("read");
        assert_eq!(
            taken,
            std::collections::BTreeMap::from([(
                "admin",
                vec![std::net::Ipv4Addr::new(10, 0, 0, 7)]
            )])
        );
        neighbour.carried.networks.push_str("lte\tconsumer\tdhcp\n");
        let wrong = "db2: its networks, line 4 has no column `vlan`: write it, a tab before it";
        let refused =
            super::run_beside(std::slice::from_ref(&neighbour)).expect_err("a wrong line");
        assert_eq!(refused.to_string(), wrong);
        let refused =
            super::taken_beside(std::slice::from_ref(&neighbour)).expect_err("a wrong line");
        assert_eq!(refused.to_string(), wrong);
    }

    /// Verifies: REQ-TEST-899. Technique: partition. Oracle: specification.
    ///
    /// The prober is told, of each network a neighbour runs, the router it
    /// never stands at and whether it hands addresses out (realuse-r2): a
    /// network run beside and one not, a router that pools and one that
    /// does not, a single machine and a class's device with another beside
    /// it, as docs/boot/testd.md, "On a network another machine of the
    /// project runs", says the line.
    #[test]
    fn the_prober_is_handed_each_network_run_beside_with_its_router_and_its_pool() {
        let wire = |card: &str, networks: &[&str]| super::plan::Wire {
            placed: super::plan::Placed::Anywhere,
            card: card.to_owned(),
            prober: "52:54:00:a1:00:00".to_owned(),
            carries: networks
                .iter()
                .map(|network| ((*network).to_owned(), false))
                .collect(),
        };
        let providing = "private\tprovider\t192.168.10.1/24\t10\t-\t\
                         192.168.10.100-192.168.10.200\t-\t-\t192.168.10.0/24\t-\n\
                         admin\tprovider\t192.168.11.1/28\t11\t-\t-\t-\t-\t192.168.11.0/28\t-\n";
        let rows = atomos_config::expectations::wire::Network::all(providing).expect("networks");
        let theirs: std::collections::BTreeMap<&str, _> =
            rows.into_iter().map(|row| (row.name, row)).collect();
        let wires = [
            wire("52:54:00:0a:00:05", &["private", "admin"]),
            wire("52:54:00:0a:00:06", &["storage"]),
        ];
        // Two other machines written on admin, none on private.
        let taken = std::collections::BTreeMap::from([(
            "admin",
            vec![
                std::net::Ipv4Addr::new(192, 168, 11, 14),
                std::net::Ipv4Addr::new(192, 168, 11, 13),
            ],
        )]);
        assert_eq!(
            super::handed_beside(&wires, Some("files"), None, (&theirs, &taken)),
            "private\tfiles\t-\t192.168.10.1/24\t192.168.10.100-192.168.10.200\t-\n\
             admin\tfiles\t-\t192.168.11.1/28\t-\t192.168.11.14,192.168.11.13\n",
            "storage is nobody's beside"
        );
        let another = [wire("52:54:00:0a:00:07", &["private"])];
        let none = std::collections::BTreeMap::new();
        assert_eq!(
            super::handed_beside(&wires[..1], None, Some(&another), (&theirs, &none)),
            "private\t52:54:00:0a:00:05\t52:54:00:0a:00:07\t192.168.10.1/24\t\
             192.168.10.100-192.168.10.200\t-\n\
             admin\t52:54:00:0a:00:05\t-\t192.168.11.1/28\t-\t-\n"
        );
    }

    #[test]
    fn the_world_answers_what_its_neighbours_ask_of_it_once_and_certifies_their_servers() {
        // The desk behind the router: its clocks and its page, beside the
        // router's own world; the vault and the keeper are the desk's own
        // test's to stand for, and a line the router's world has is its.
        let own = "resolver\t9.9.9.9\tdns.quad9.net\nclock\tptbtime1.ptb.de\n";
        let desk = "resolver\t9.9.9.9\tdns.quad9.net\nclock\tptbtime1.ptb.de\nclock\tsth1.nts.netnod.se\n\
                    page\tstatus.example.net\t443\t/health\t200\tall well\n\
                    gateway\tuplink\t198.51.100.1\nvault\thypervisor\n";
        let other = "clock\tsth1.nts.netnod.se\npage\tstatus.example.net\t8443\t/\t204\t\n";
        let (world, certified) = super::beside_worlds(own, [desk, other].into_iter());
        assert_eq!(
            world,
            "clock\tsth1.nts.netnod.se\npage\tstatus.example.net\t443\t/health\t200\tall well\n\
             gateway\tuplink\t198.51.100.1\npage\tstatus.example.net\t8443\t/\t204\t\n"
        );
        assert_eq!(certified, ["sth1.nts.netnod.se", "status.example.net"]);
        assert_eq!(
            super::beside_worlds(own, std::iter::empty()),
            (String::new(), Vec::new())
        );
    }

    #[test]
    fn a_neighbour_s_threat_feed_without_a_key_is_served_as_a_page_of_the_world() {
        // Decision 0089: Feodo Tracker needs no key, and the world serves it
        // for the router behind the image; URLhaus's key is in the
        // neighbour's vault, which is not the test's to open. Its TAXII 2.1
        // collection (roadmap M5.175) is served too: the world asks no
        // credentials, so none of the vault's is needed.
        let url = "https://cti.example.org/taxii2/api1/collections/\
                   91a7b528-80eb-42ed-a74d-c6fbd5a26116/";
        let router = format!(
            "resolver\t9.9.9.9\tdns.quad9.net\nfeed\tfeodo\t-\t-\nfeed\turlhaus\tabuse-ch\t-\n\
             feed\tcollection\tcti\t{url}\n"
        );
        let (world, certified) = super::beside_worlds("", [router.as_str()].into_iter());
        let collected = atomos_config::expectations::wire::Fed {
            feed: atomos_feeds::feed::Feed::Collection,
            entry: Some("cti".to_owned()),
            collection: Some(url.to_owned()),
        }
        .page("");
        assert!(
            collected.starts_with(
                "page\tcti.example.org\t443\t/taxii2/api1/collections/\
                 91a7b528-80eb-42ed-a74d-c6fbd5a26116/objects/?match%5Btype%5D=indicator\t200\t{"
            ),
            "{collected}"
        );
        assert_eq!(
            world,
            format!(
                "page\tfeodotracker.abuse.ch\t443\t/downloads/ipblocklist_recommended.txt\t200\t\
                 # The test world's list.\\n192.88.99.66\\n\n{collected}\
                 resolver\t9.9.9.9\tdns.quad9.net\n"
            )
        );
        assert_eq!(certified, ["feodotracker.abuse.ch", "cti.example.org"]);
    }
}
