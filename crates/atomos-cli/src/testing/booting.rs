// SPDX-License-Identifier: Apache-2.0

//! A boot of the image beside the prober: the wires between them and the
//! project's other machines, the providers in front of the networks it dials,
//! and both machines started and asked.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_config::expectations::wire::{NETWORKS, Network};
use atomos_config::schema::networks::Addressing;
use atomos_output::Output;
use atomos_qemu::machine::{Capture, Card, HardwareAddress};
use atomos_secret::SecretBox;
use atomos_test_image::fitting::{Aired, TestFitting, stands_in_for_setup};
use atomos_test_world::answer::Speaker;

use super::building::{fitted_for_a_test, keeps_what_testd_links};
use super::connections::Windows;
use super::disturbing::{Disturbance, Disturbed, Machines};
use super::handing::{aired, handed, opened};
use super::impairment::Conditions;
use super::qemu::Running;
use super::record::Listening;
use super::report::Given;
use super::telling::{
    Asking, Counting, answer_told, answered_by_the_machines, answers_of, asked_once, last_said,
    operators_step,
};
use super::{
    ANSWERING, ASKED_INSIDE, ASKED_OUTSIDE, Beside, Besides, Boot, Carried, Ends, FLOODS,
    MACHINE_STARTED, Neighbour, PROBER_MEMORY, PROBER_STARTED, PROBING, STANDING, Shadow, Wiring,
    disturbing, measuring, plan, pulling, qemu, report, switch,
};

/// The machine `name` of the project, which `carried` describes, as its
/// own test boots it beside the image: in `firmware`, from its disk `disk`
/// laid out in `sector`, on `cards`, its vault opened as `vault` says and
/// the blank disks beside its own, `beside` -- those its mounts and pools
/// look for, and the `NVMe` disk its floor asks for; with the memory and
/// the display adapter its image carries -- something that shows on its
/// screen shows there beside the image as well -- on the clock under test,
/// nothing handed to it and no line to the harness.
fn beside_it<'a>(
    (name, carried): (&'a str, &Carried),
    firmware: &'a qemu::Firmware,
    (disk, sector): (&'a Path, atomos_image::sector::Size),
    cards: Vec<Card>,
    (vault, beside): (Option<qemu::Opened<'a>>, qemu::Beside),
) -> qemu::Machine<'a> {
    qemu::Machine {
        name,
        disk,
        sector,
        memory: carried.memory,
        processors: carried.processors,
        clock: qemu::Clock::under_test(),
        firmware,
        cards,
        handed: Vec::new(),
        vault,
        credentials: Vec::new(),
        beside,
        lines: qemu::Lines::default(),
        display: carried.display,
    }
}

/// The step the image's own answers are waited for in.
const FROM_INSIDE: &str = "Wait for its answers to what is asked from inside";

/// The step the prober's answers are waited for in.
const FROM_EVERY_NETWORK: &str = "Wait for the prober's answers from every network";

/// What of the neighbours' worlds, `theirs`, the world the prober stands
/// for answers beside the image's own, `own`: their resolvers, clocks and
/// pages, the DNS threat feeds they fetch without a key, as pages (decision
/// 0089), and the router a fixed public address leaves through, where the
/// world stands on it (Q-275) -- a line each, none twice and none the
/// image's world has -- and the names of their clocks and their pages'
/// hosts, which the world's certificate is for.
fn beside_worlds<'a>(own: &str, theirs: impl Iterator<Item = &'a str>) -> (String, Vec<String>) {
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
/// where it joins `network` by DHCP -- or at a fixed address, beside the
/// router its world names (Q-275) -- and the internet is behind the network
/// (Q-330): what the prober stands as the world on. Not a session it dials,
/// whose provider the test does not stand for beside it.
///
/// # Errors
///
/// A line of `networks` that is no network, or one its form cannot write
/// again.
fn way_out(networks: &str, network: &str) -> Result<Option<String>, Error> {
    let found = Network::all(networks)?.into_iter().find(|it| {
        matches!(
            it,
            Network {
                name,
                role: "consumer",
                address,
                internet: "exposed" | "outbound",
                ..
            } if *name == network && address.parse() != Ok(Addressing::Pppoe)
        )
    });
    Ok(found.map(|it| NETWORKS.write(it.columns())).transpose()?)
}

/// What a booted image's test is handed beside the machines: the providers
/// it dials, each with the network it is in front of, the links of its
/// wires, and a member of its cluster booted beside it, where one is
/// (decision 0148).
pub(super) type Alongside<'a> = (
    &'a [(&'a str, &'a atomos_provider_simulator::Concentrator)],
    &'a Conditions,
    Option<&'a qemu::Running>,
);

/// Of the machines started beside the image, in the order of their
/// `names`, the first that is a member of `cluster` and not the `hub` that
/// pulls the image's backups: the member a disturbance stops a while, kept
/// apart from the hub's line, which is asked meanwhile (decision 0148).
pub(super) fn member_of<'n>(
    names: impl IntoIterator<Item = &'n str>,
    cluster: &[String],
    hub: Option<&str>,
) -> Option<usize> {
    names
        .into_iter()
        .position(|name| Some(name) != hub && cluster.iter().any(|member| member == name))
}

/// The networks the machines `neighbours` run -- each a provider's in the
/// networks its image carries -- which are theirs, never the world's.
///
/// # Errors
///
/// A neighbour's networks file with a line that is no network, said with
/// the neighbour's name and the line's number.
pub(super) fn run_beside(neighbours: &[Neighbour]) -> Result<BTreeSet<&str>, Error> {
    let mut run = BTreeSet::new();
    for neighbour in neighbours {
        let networks = Network::all(&neighbour.carried.networks)
            .map_err(|why| anyhow!("{}: its networks, {why}", neighbour.name))?;
        run.extend(
            networks
                .into_iter()
                .filter(|it| it.role == "provider")
                .map(|it| it.name),
        );
    }
    Ok(run)
}

impl Boot<'_> {
    /// The project's other machines beside the image, on the segments they
    /// share with it -- each a switch, every card on one, its links as
    /// `conditions` say -- and on theirs, whose links nothing degrades.
    fn beside_it(
        &self,
        at: &Path,
        providers: &[(usize, atomos_provider_simulator::Concentrator)],
        conditions: &Arc<Conditions>,
    ) -> Result<Besides, Error> {
        use std::fmt::Write as _;
        let carried = self.carried;
        if self.neighbours.is_empty() {
            return Ok(Besides::default());
        }
        let mut taken: Vec<String> = carried
            .wires
            .iter()
            .flat_map(|wire| [wire.card.clone(), wire.prober.clone()])
            .collect();
        let mut all: Vec<(&str, Vec<plan::Wire>)> = vec![(
            self.found.named.unwrap_or(self.display),
            carried.wires.clone(),
        )];
        for neighbour in self.neighbours {
            let bindings = atomos_config::expectations::wire::bindings(&neighbour.carried.networks)
                .map_err(|why| anyhow!("{}: its networks, {why}", neighbour.name))?;
            let wires = plan::wires_beside(&bindings, &mut taken)
                .map_err(|why| anyhow!("{}: {why}", neighbour.name))?;
            all.push((neighbour.name.as_str(), wires));
        }
        let segments = plan::segments(&all, &mut taken).map_err(|why| anyhow!(why))?;
        let mut cards: Vec<Vec<Option<Card>>> = all[1..]
            .iter()
            .map(|(_, wires)| vec![None; wires.len()])
            .collect();
        let mut besides = Besides::default();
        for segment in &segments {
            if segment.ports.iter().all(|(machine, _)| *machine == 0) {
                continue;
            }
            let image = segment
                .ports
                .iter()
                .find(|(machine, _)| *machine == 0)
                .map(|(_, wire)| *wire);
            // A neighbour's way out the image is not on: the world behind it.
            let world = image.is_none().then(|| self.way_out_on(segment));
            let world = world.transpose()?.flatten();
            if let Some(wire) = image
                && providers.iter().any(|(on, _)| *on == wire)
            {
                bail!(
                    "{}: {} is dialed through a provider the test stands in front of, and \
                     another machine of the project is on it, which the test does not boot \
                     beside a provider yet",
                    self.display,
                    segment.name
                );
            }
            let prober = segment.ports.len();
            let stood_on = image.is_some() || world.is_some();
            let links = image.map_or_else(Arc::default, |_| Arc::clone(conditions));
            let ports = vec![switch::Port::Card; prober + usize::from(stood_on)];
            let switch = switch::Switch::start(at, &segment.name, &ports, links)
                .with_context(|| format!("starting the switch on {}", segment.name))?;
            if let Some(line) = world {
                let _ = writeln!(besides.world_networks, "{line}");
                let _ = writeln!(
                    besides.world_wires,
                    "{}\t{}\tuntagged",
                    segment.name, segment.prober
                );
                besides.world_cards.push(Card {
                    address: address(&segment.prober)?,
                    slot: None,
                    network: switch.network(prober),
                    capture: None,
                });
            }
            for (port, (machine, wire)) in segment.ports.iter().enumerate() {
                if *machine == 0 {
                    besides
                        .shared
                        .insert(*wire, (switch.network(port), switch.network(prober)));
                    continue;
                }
                let on = &all[*machine].1[*wire];
                cards[machine - 1][*wire] = Some(Card {
                    address: address(&on.card)?,
                    slot: match on.placed {
                        plan::Placed::Slot(slot) => Some(slot),
                        plan::Placed::Anywhere => None,
                    },
                    network: switch.network(port),
                    capture: None,
                });
            }
            besides.switches.push(switch);
        }
        besides.cards = cards
            .into_iter()
            .map(|cards| cards.into_iter().flatten().collect())
            .collect();
        besides.provided = self.provided(&all)?;
        (besides.world, besides.certified) = self.worlds();
        Ok(besides)
    }

    /// A neighbour's way out on `segment`, which the image is not on: where
    /// the prober stands as the world behind it, the neighbour's line of it.
    fn way_out_on(&self, segment: &plan::Segment) -> Result<Option<String>, Error> {
        for (machine, _) in &segment.ports {
            let neighbour = &self.neighbours[machine - 1];
            let found = way_out(&neighbour.carried.networks, &segment.name)
                .map_err(|why| anyhow!("{}: its networks, {why}", neighbour.name))?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// The networks the image joins that a neighbour runs, each with the
    /// image's name -- or, for a class's device, whose name it makes at boot,
    /// its card on the wire, and another device's of its class beside it --
    /// as the prober is handed them. `all` is every machine's wires, the
    /// image's first and the neighbours' in their order.
    fn provided(&self, all: &[(&str, Vec<plan::Wire>)]) -> Result<String, Error> {
        use std::fmt::Write as _;
        let named = self.found.named.unwrap_or(self.display);
        let another = self
            .neighbours
            .iter()
            .position(|neighbour| neighbour.another)
            .and_then(|index| all.get(index + 1));
        let theirs = run_beside(self.neighbours)?;
        let mut provided = String::new();
        for wire in &self.carried.wires {
            let found_by = if self.found.class { &wire.card } else { named };
            for (network, _) in &wire.carries {
                if !theirs.contains(network.as_str()) {
                    continue;
                }
                let _ = write!(provided, "{network}\t{found_by}");
                // The other device's card on the same network.
                if let Some(card) = another.and_then(|(_, wires)| {
                    wires
                        .iter()
                        .find(|wire| wire.carries.iter().any(|(on, _)| on == network))
                        .map(|wire| &wire.card)
                }) {
                    let _ = write!(provided, "\t{card}");
                }
                provided.push('\n');
            }
        }
        Ok(provided)
    }

    /// What the world the prober stands for answers beside the image's own:
    /// the neighbours' resolvers, clocks and pages, a line each, and the
    /// names of their clocks and their pages' hosts.
    fn worlds(&self) -> (String, Vec<String>) {
        beside_worlds(
            &self.carried.world,
            self.neighbours
                .iter()
                .map(|neighbour| neighbour.carried.world.as_str()),
        )
    }

    /// The image made from the one that ships for a test: with the copy of
    /// its vault, the access points of the WLANs it joins, and whether it
    /// breaks what it claims.
    fn made(&self, shadow: Option<&Shadow>, breaking: bool) -> Result<Vec<u8>, Error> {
        // Not of an image that keeps no package of what the daemon links.
        let carried = keeps_what_testd_links(self.path).map(|()| self.carried)?;
        let passphrases = aired(carried, shadow)?;
        let aired: Vec<Aired<'_>> = carried
            .radios
            .iter()
            .zip(&passphrases)
            .map(|(aerial, passphrase)| Aired {
                network: &aerial.radio.network,
                port: Some(&aerial.port),
                ssid: &aerial.radio.ssid,
                passphrase: passphrase.expose_secret(),
                wire: &aerial.wire,
            })
            .collect();
        atomos_test_image::tested(
            &carried.image.uki,
            &TestFitting {
                vault: shadow.map(|shadow| shadow.written.as_str()),
                breaking,
                // The long run's: on the virtual clock, its periods short
                // (Q-266).
                short_periods: qemu::Clock::under_test() == qemu::Clock::Virtual,
                aired: &aired,
                // Where the TPM opens the vault, the test stands in for atomos
                // Setup, which stages it sealed (decision 0258).
                setup: stands_in_for_setup(shadow.map(|shadow| shadow.way)),
                ..self.testd.booted(breaking).fitting()
            },
        )
        .context("making the image a test boots")
    }

    /// Boot the image -- made for a test, or one that breaks what it claims
    /// once it has answered -- beside the prober and the providers it dials,
    /// their files in `at`, and wait for them as `waited` does, which is
    /// handed the providers with the networks they are in front of, and the
    /// conditions of the links of every wired segment the image is on.
    pub(super) fn booted<T>(
        &self,
        at: &Path,
        breaking: bool,
        waited: impl FnOnce(
            &qemu::Machine<'_>,
            Option<&qemu::Machine<'_>>,
            Alongside<'_>,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let carried = self.carried;
        // An image that ships is tested as the image made from it for a test:
        // its root, its kernel, everything it carries, with the daemon laid
        // over it (Q-184) -- and the copy of its vault, which is the run's
        // own and so is not kept, as an image that breaks what it claims is
        // not. One fitted for a test already is booted as it is.
        let fitted = match (carried.fitted, self.shadow, breaking) {
            (true, _, _) => None,
            (false, None, false) => Some(fitted_for_a_test(
                self.root,
                (self.path, &carried.image.uki),
                self.testd,
                false,
            )?),
            (false, shadow, breaking) => Some(self.made(shadow, breaking)?),
        }
        .map(|uki| self.enrolled.signed(&uki))
        .transpose()?;
        // The disk it starts from, the one it has: the test image's UKI
        // with its system in slot A, or its own disk with the test image's
        // UKI on its ESP -- one fitted for a test already starting its own
        // -- and the disks stood in for its pools listed there (Q-370).
        let uki = fitted.as_deref().unwrap_or(&carried.image.uki);
        let (disk, sector) = carried.disk(at, "image", (self.path, uki))?;
        // And the prober the same way: its test image's UKI with its system
        // in slot A, started by its systemd-boot from a disk laid out around
        // them -- a virtual machine's of no pools (decision 0141).
        let prober = self
            .prober
            .map(|prober| prober.disk(at).map(|disk| (prober, disk)))
            .transpose()?;
        let credential = at.join("vault.credential");
        let opened = self
            .shadow
            .map(|shadow| opened(shadow, &credential))
            .transpose()?;
        // A provider in front of every network the image dials, the prober
        // beyond it (Q-157).
        let providers = providers(carried, self.shadow, at)
            .with_context(|| format!("{}: the providers it dials", self.display))?;
        // The project's other machines beside it, started before it so that
        // the networks they run are there when it comes up; and every wire
        // of the image's on a switch, whose links its disturbances degrade.
        let conditions = Arc::new(Conditions::default());
        let besides = self.beside_it(at, &providers, &conditions)?;
        let (own, plugged) = plugged(carried, (&providers, &besides.shared), at, &conditions)
            .with_context(|| format!("{}: the switches on its wires", self.display))?;
        let mut keys = self.keys;
        keys.provided = (!besides.provided.is_empty()).then_some(besides.provided.as_str());
        keys.besides = Some(&besides);
        keys.unasked = breaking;
        let neighbours = self.neighbours_started(at, &beside(at)?, &besides)?;
        // On a run that breaks what the image claims, each machine has a line
        // to its daemon, which takes turns on it: the image breaking a claim,
        // the prober asking it (docs/boot/testd.md, "Asked on its line"). And
        // on one that disturbs it, the image is told on its line to answer
        // again, or to reboot.
        // The claims left out, as a system credential of the image's, which
        // its daemon reads before it asks anything; and the attack round
        // asked, which a run makes of every attack it does not leave out
        // (decision 0152) -- an ordinary start of a test machine makes none.
        let credential = |name: &str, value: &str| {
            let file = at.join(format!("{name}.credential"));
            std::fs::write(
                &file,
                format!("io.systemd.credential:atomos.{name}={value}"),
            )
            .with_context(|| format!("writing {}", file.display()))
            .map(|()| file)
        };
        let mut credentials = vec![credential("attacks", "asked")?];
        if let Some(left) = self.keys.left_out {
            credentials.push(credential("left-out", left)?);
        }
        let (mut image, prober) = machines(
            carried,
            (at, self.enrolled.firmware()),
            ((&disk, sector), opened, credentials),
            prober.as_ref().map(|(prober, disk)| {
                (
                    disk.as_path(),
                    prober.enrolled.firmware(),
                    carried.claims.as_str(),
                    keys,
                )
            }),
            (
                Wiring {
                    plugged: &plugged,
                    beyond: &besides.world_cards,
                },
                self.memory,
                self.capture && !breaking,
            ),
        )
        .map_err(|why| anyhow!("{}: {why}", self.display))?;
        image.beside = carried.disks(at, "image", self.display)?;
        let dialled: Vec<(&str, &atomos_provider_simulator::Concentrator)> = carried
            .providers
            .iter()
            .zip(&providers)
            .map(|(provider, (_, concentrator))| (provider.network.as_str(), concentrator))
            .collect();
        // The neighbours down once it is waited for, and the switches
        // between them with them, and those on the image's other wires; a
        // member of its cluster beside it, where one is, which a
        // disturbance takes away a while (decision 0148).
        let wait = |member: Option<&qemu::Running>| {
            waited(&image, prober.as_ref(), (&dialled, &conditions, member))
        };
        let waited = self.pulled_meanwhile(neighbours, super::pulling::LINE, wait);
        drop(besides);
        drop(own);
        // What each provider saw, beside what both machines said: why a
        // session did not come up is the provider's to say.
        for (index, (_, provider)) in providers.iter().enumerate() {
            let _ = std::fs::write(
                at.join(format!("provider{index}.log")),
                provider.seen().join("\n"),
            );
        }
        waited
    }
}

/// The directory in the run's `at` the project's other machines keep their
/// files in -- disks, firmware variables, TPMs, serial lines -- only this
/// user's, as the run's is: a machine of the project may be called what the
/// image or the prober is, and none of its files is theirs.
///
/// # Errors
///
/// Where it cannot be made.
fn beside(at: &Path) -> Result<PathBuf, Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let beside = at.join("beside");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&beside)
        .with_context(|| format!("making {}", beside.display()))?;
    Ok(beside)
}

impl Boot<'_> {
    /// Each of the project's other machines, started on its cards: as it was
    /// built, its vault opened by its own passphrase, where it opens one --
    /// in `run`, the run's directory its wires and switches are in, its files
    /// in `at`, a directory of their own below it ([`beside`]).
    fn neighbours_started(
        &self,
        run: &Path,
        at: &Path,
        besides: &Besides,
    ) -> Result<Vec<Running>, Error> {
        let mut running = Vec::with_capacity(self.neighbours.len());
        for (neighbour, cards) in self.neighbours.iter().zip(&besides.cards) {
            let carried = &neighbour.carried;
            // As its own test boots it: made for a test, which trusts the
            // world the prober signs and certifies -- a router as it ships
            // refuses every name of that world, and its desk gets none.
            let fitted = if carried.fitted {
                carried.image.uki.clone()
            } else {
                // Where its TPM opens its vault, with the stand-in for
                // atomos Setup that seals the passphrase handed beside it.
                neighbour.enrolled.signed(&fitted_for_a_test(
                    self.root,
                    (&neighbour.path, &carried.image.uki),
                    self.testd.with(&neighbour.fixtures),
                    stands_in_for_setup(carried.vault),
                )?)?
            };
            let (disk, sector) = carried.disk(at, &neighbour.name, (&neighbour.path, &fitted))?;
            let credential = at.join(format!("{}.vault.credential", neighbour.name));
            let vault = match (carried.vault, &neighbour.passphrase) {
                (Some(way), Some(passphrase)) => {
                    Some(super::handing::vault_handed(way, passphrase, &credential)?)
                }
                (Some(_), None) => bail!(
                    "{} opens its vault at boot, and nothing beside it has its passphrase",
                    neighbour.name
                ),
                (None, _) => None,
            };
            // The disks its mounts and pools look for, as the image under
            // test is given them -- its pools wait a minute at boot for the
            // members its ESP lists, where none come -- and the NVMe disk its
            // floor asks for (Q-513).
            let beside = carried.disks(at, &neighbour.name, &neighbour.name)?;
            let mut machine = beside_it(
                (&neighbour.name, carried),
                neighbour.enrolled.firmware(),
                (&disk, sector),
                cards.clone(),
                (vault, beside),
            );
            // Its lines to the hub that pulls it, where the image is one.
            machine.lines = pulling::lines(self.carried.hub.as_ref(), &neighbour.name);
            running.push(
                self.launcher
                    .started(&machine, run, at)
                    .with_context(|| format!("starting {} beside it", neighbour.name))?,
            );
        }
        // One the test stands in for atomos Setup for starts again once its
        // seal is staged (decision 0258): each waited for past that start,
        // after which a reboot it asks for ends it, as the image's does.
        super::qemu::past_their_staged_starts(running)
    }
}

/// The providers the image dials, each in front of its network's wire: the
/// account its world names let in with the password the vault holds for it,
/// and the prober beyond it. With the wire each stands on, by its index.
fn providers(
    carried: &Carried,
    shadow: Option<&Shadow>,
    run: &Path,
) -> Result<Vec<(usize, atomos_provider_simulator::Concentrator)>, Error> {
    carried
        .providers
        .iter()
        .enumerate()
        .map(|(index, provider)| {
            let network = &provider.network;
            let wire = carried
                .wires
                .iter()
                .position(|wire| wire.carries.iter().any(|(on, _)| on == network))
                .ok_or_else(|| anyhow!("{network} dials a provider, and is on no wire"))?;
            let others = carried.wires[wire].carries.len() - 1;
            if others > 0 {
                bail!(
                    "{network} dials a provider on a wire that carries {others} more network(s): \
                     the provider stands on a wire of its own"
                );
            }
            let Some(shadow) = shadow else {
                bail!(
                    "{network} dials a provider whose password is in a vault the test does not \
                     open: one a TPM opens, or an image fitted for a test already"
                );
            };
            let password = shadow.vault.get(&provider.entry).with_context(|| {
                format!(
                    "the password of {network}'s provider, {:?} in the vault",
                    provider.entry
                )
            })?;
            let at = run.join(format!("provider{index}"));
            std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
            // EAP-MD5 asked for first, which every image must decline (the
            // cryptography standard of 2026-12-13) -- an image that agrees
            // never has its session -- and then PAP or CHAP, whichever the
            // image asks for, CHAP where it asks for neither.
            let concentrator = atomos_provider_simulator::Concentrator::start(
                &at,
                atomos_provider_simulator::Terms {
                    account: provider.account.clone(),
                    password: SecretBox::new(Box::from(password.expose_secret().as_slice())),
                    proof: atomos_provider_simulator::Proof::EapMd5,
                    beyond: true,
                },
            )
            .with_context(|| format!("standing a provider in front of {network}"))?;
            Ok((wire, concentrator))
        })
        .collect()
}

/// Every wire of the image's on a switch (M3.175), its links as
/// `conditions` say, so that every wired segment the image is on can be degraded
/// and cleared: a wire another machine of the project shares on the
/// segment's switch, `shared`; any other on a switch of its own, the
/// prober's card beside the image's -- or, where a provider stands on the
/// wire, the provider's end patched into it, the prober beyond the provider
/// (Q-157). The switches of its own, and what each wire is plugged into, in
/// the order of the wires. A switch of its own is named `wire.<index>`: a
/// dot is in no network's name, which a segment's switch is named after.
///
/// # Errors
///
/// Where a switch cannot be started, or a provider has no world beyond it.
fn plugged(
    carried: &Carried,
    (providers, shared): (
        &[(usize, atomos_provider_simulator::Concentrator)],
        &super::Shared,
    ),
    at: &Path,
    conditions: &Arc<Conditions>,
) -> Result<(Vec<switch::Switch>, Vec<Ends>), Error> {
    let mut own = Vec::new();
    let mut plugged = Vec::with_capacity(carried.wires.len());
    for index in 0..carried.wires.len() {
        if let Some(ends) = shared.get(&index) {
            plugged.push(ends.clone());
            continue;
        }
        let provider = providers
            .iter()
            .find(|(on, _)| *on == index)
            .map(|(_, provider)| provider);
        let name = format!("wire.{index}");
        let started = |far: switch::Port| {
            switch::Switch::start(
                at,
                &name,
                &[switch::Port::Card, far],
                Arc::clone(conditions),
            )
            .with_context(|| format!("starting the switch on its wire {index}"))
        };
        let (switch, prober) = if let Some(provider) = provider {
            (
                started(switch::Port::Patched(provider.card().clone()))?,
                provider.beyond().cloned().ok_or_else(|| {
                    anyhow!("the provider on its wire {index} stands for no world")
                })?,
            )
        } else {
            let switch = started(switch::Port::Card)?;
            let prober = switch.network(1);
            (switch, prober)
        };
        plugged.push((switch.network(0), prober));
        own.push(switch);
    }
    Ok((own, plugged))
}

/// The prober's cards: one on each of the image's wires, plugged as
/// `plugged` says, and those beyond them.
fn probers_cards(
    carried: &Carried,
    Wiring { plugged, beyond }: &Wiring<'_>,
) -> Result<Vec<Card>, Error> {
    carried
        .wires
        .iter()
        .zip(*plugged)
        .map(|(on, (_, theirs))| {
            Ok(Card {
                address: address(&on.prober)?,
                slot: None,
                network: theirs.clone(),
                capture: None,
            })
        })
        .chain(beyond.iter().cloned().map(Ok))
        .collect()
}

/// A card's hardware address as the plan writes one, which it drew or
/// found in the settings as the description takes one.
///
/// # Errors
///
/// It is none: a plan of another rule than the description's.
fn address(written: &str) -> Result<HardwareAddress, Error> {
    Ok(written.parse()?)
}

/// The image under test, booted from `disk` with a card on each wire, and
/// the prober booted from its own, with a card on the other end of each and
/// the image's claims, networks, world and wires handed to it -- each
/// started from the one disk it has; the image handed what opens its vault,
/// where it opens one. The image starts in `firmware`, the prober in its
/// own, their files in `run`.
fn machines<'a>(
    carried: &'a Carried,
    (run, firmware): (&Path, &'a qemu::Firmware),
    ((disk, sector), vault, credentials): (
        (&'a Path, atomos_image::sector::Size),
        Option<qemu::Opened<'a>>,
        Vec<PathBuf>,
    ),
    prober: Option<(&'a Path, &'a qemu::Firmware, &str, Beside<'_>)>,
    (wiring, memory, capture): (Wiring<'_>, Option<std::num::NonZeroU64>, bool),
) -> Result<(qemu::Machine<'a>, Option<qemu::Machine<'a>>), Error> {
    let image = qemu::Machine {
        name: "image",
        disk,
        sector,
        memory: memory.unwrap_or(carried.memory),
        processors: carried.processors,
        clock: qemu::Clock::under_test(),
        firmware,
        cards: carried
            .wires
            .iter()
            .zip(wiring.plugged)
            .enumerate()
            .map(|(index, (on, (ours, _)))| {
                Ok(Card {
                    address: address(&on.card)?,
                    slot: match on.placed {
                        plan::Placed::Slot(slot) => Some(slot),
                        plan::Placed::Anywhere => None,
                    },
                    network: ours.clone(),
                    capture: capture.then(|| Capture {
                        file: run.join(format!("card{index}.pcap")),
                        length: atomos_config::expectations::traffic::KEPT,
                    }),
                })
            })
            .collect::<Result<_, Error>>()?,
        handed: Vec::new(),
        vault,
        credentials,
        beside: qemu::Beside::default(),
        // Always: a run ends by asking it once more what AppArmor refused
        // while it ran ([`refusals`]), and the breaking run and a
        // disturbance ask it on its line as well.
        lines: qemu::Lines {
            asked: true,
            timekeeping: None,
        },
        display: carried.display,
    };
    let prober = match prober {
        Some((disk, firmware, asking, keys)) => Some(qemu::Machine {
            name: "prober",
            disk,
            // The disk the test laid around the prober's UKI.
            sector: super::building::SECTOR,
            memory: PROBER_MEMORY,
            processors: std::num::NonZeroU32::MIN,
            clock: qemu::Clock::Real,
            firmware,
            cards: probers_cards(carried, &wiring)?,
            handed: handed(run, carried, asking, keys)?,
            vault: None,
            credentials: Vec::new(),
            // Always: the operator's tests are asked on it once the image
            // has answered (Q-186), and every claim it asks while the image
            // breaks it.
            beside: qemu::Beside::default(),
            lines: qemu::Lines {
                asked: true,
                // The world's clock the image's, where no clock outside the
                // image keeps pace with its own (decision 0132).
                timekeeping: (image.clock == qemu::Clock::Virtual).then(|| image.monitor_in(run)),
            },
            // Nothing shows on its screen: it asks over its wires and its
            // line.
            display: atomos_qemu::machine::Display::None,
        }),
        None => None,
    };
    Ok((image, prober))
}

/// Whether a claim failed of those `said` answers, by `speaker`'s lines, or
/// was not judged: neither is a pass.
fn failed(said: &str, speaker: Speaker) -> bool {
    said.lines()
        .filter_map(|line| report::answered(line, speaker))
        .any(|claim| matches!(claim.given, Given::Failed(_) | Given::Unjudged(_)))
}

/// Whether the run disturbs the machine: where `disturbing` asks it to,
/// once every claim held, by the image and by the prober (Q-187) -- a
/// machine whose claims did not all hold fails as it is, and disturbing it
/// would say nothing more.
fn disturbs(disturbing: &[Disturbance], (image_said, prober_said): (&str, &str)) -> bool {
    !disturbing.is_empty()
        && !failed(image_said, Speaker::Machine)
        && !failed(prober_said, Speaker::Prober)
}

/// The prober started by `launcher` from `run`, the first boot's or the
/// breaking boot's, once it says it stands on every wire.
pub(super) fn standing_prober(
    launcher: &dyn qemu::Launcher,
    prober: &qemu::Machine<'_>,
    run: &Path,
) -> Result<Running, Error> {
    let mut running = launcher.started(prober, run, run)?;
    last_said(
        &mut running,
        "the prober",
        "standing on its wires",
        STANDING,
        "TESTD probed ",
        |said| said.contains("TESTD probing"),
    )?;
    Ok(running)
}

/// Each flood of `floods` the prober held, as it said in `prober_said`,
/// asked again between two counts of the image's table
/// ([`super::flooding::counted`]): the prober's lines from then on.
fn floods_counted(
    (image, prober): (&mut Running, &mut Running),
    floods: &[String],
    prober_said: &str,
) -> Result<String, Error> {
    let held = report::held(prober_said, Speaker::Prober);
    let image = &mut |line: &str, patience, answered: &dyn Fn(&str) -> bool| {
        image.told(line, patience, answered)
    };
    let prober = &mut |line: &str, patience, answered: &dyn Fn(&str) -> bool| {
        prober.told(line, patience, answered)
    };
    super::flooding::counted((image, prober), floods, &held)
}

/// What a run asks of a machine: its name as said, the disturbances it
/// brings about, the claims it leaves out, each as the left-out answer, and
/// in a coverage run the services it measures.
pub(super) type Asks<'a> = (
    &'a str,
    &'a [Disturbance],
    &'a BTreeMap<String, String>,
    Option<&'a measuring::Measured>,
);

/// The machines of a boot, the image and the prober where one runs, and
/// the launcher that starts them ([`super::Asked::launcher`]).
pub(super) type Launched<'a> = (
    &'a dyn qemu::Launcher,
    &'a qemu::Machine<'a>,
    Option<&'a qemu::Machine<'a>>,
);

/// What both machines said of a run's first boot: the image's answers, the
/// prober's, each disturbance, and in a coverage run each service's
/// coverage as the image's daemon answered it.
pub(super) type Said = (String, String, Vec<Disturbed>, Vec<measuring::Answer>);

/// Start both machines, the prober first so that it is on every wire when
/// the image comes up, and wait for what each says: the image's answers,
/// where a daemon in it gives them, and the prober's -- each operator's test
/// the prober asks drawn into `windows`, where the run keeps its captures --
/// each service of `measured` asked for its coverage after every claim, and
/// last what `AppArmor` refused.
pub(super) fn asked_by_both(
    output: &Output,
    (display, disturbing, left, measured): Asks<'_>,
    carried: &Carried,
    (run, windows): (&Path, &mut Windows),
    (launcher, image, prober): Launched<'_>,
    (dialled, links, member): Alongside<'_>,
    listening: Option<Listening<'_>>,
) -> Result<Said, Error> {
    let route = output.route(format!("Test {display}"));
    let standing =
        prober.map(|_| route.add_timed(starting_the_prober(carried.wires.len()), PROBER_STARTED));
    let starting = route.add_timed(format!("Start {display}"), MACHINE_STARTED);
    let answering = route.add_timed(FROM_INSIDE, ASKED_INSIDE);
    let probing = prober.map(|_| route.add_timed(FROM_EVERY_NETWORK, ASKED_OUTSIDE));
    let testing = operators_step(&route, carried, prober);
    let floods = super::flooding::flooded(&carried.claims);
    let flooding = prober
        .filter(|_| !floods.is_empty())
        .map(|_| route.add_timed("Count its connection table around each flood", FLOODS));
    let measuring = measuring::step(&route, measured);
    route.plan();
    let counting = Counting::said(output, answered_by_the_machines(carried, left));

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => {
            Some(route.run(step, || standing_prober(launcher, prober, run))?)
        }
        _ => None,
    };
    let mut running = route.run(starting, || launcher.started(image, run, run))?;
    let image_said = route.run(answering, || {
        let mut telling = answers_of(output, Speaker::Machine, (&counting, listening));
        last_said(
            &mut running,
            display,
            "the summary of its answers",
            carried.answering(),
            "TESTD ",
            |said| {
                telling.heard(said);
                report::summed_up(said, "TESTD ")
            },
        )
    })?;
    let prober_said = match (probing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => route.run(step, || {
            let mut telling = answers_of(output, Speaker::Prober, (&counting, listening));
            last_said(
                prober,
                "the prober",
                "the summary of what it asked",
                PROBING,
                "TESTD probed ",
                |said| {
                    telling.heard(said);
                    report::summed_up(said, "TESTD probed ")
                },
            )
        })?,
        _ => String::new(),
    };
    let prober_said = match (testing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => {
            let asked = route.run(step, || {
                let asking = Asking::first(&counting, listening, windows);
                asked_once(output, prober, &image_said, asking)
            })?;
            prober_said + &asked
        }
        _ => prober_said,
    };
    let prober_said = match (flooding, prober_running.as_mut()) {
        (Some(step), Some(prober)) => {
            let counted = route.run(step, || {
                floods_counted((&mut running, prober), &floods, &prober_said)
            })?;
            prober_said + &counted
        }
        _ => prober_said,
    };
    let disturbed = if disturbs(disturbing, (&image_said, &prober_said)) {
        disturbing::disturbed(
            output,
            display,
            &mut Machines {
                image: &mut running,
                cards: image.cards.len(),
                prober: prober_running.as_mut(),
                dialled,
                member,
                failover: super::plan::failover(&carried.networks, &carried.wires, &carried.world)
                    .map_err(|why| anyhow!("{display}: its networks, {why}"))?,
                links,
                claims: &carried.claims,
            },
            &disturbing::Held::of(&image_said, &prober_said, &carried.claims),
            disturbing,
        )?
    } else {
        Vec::new()
    };
    // In a coverage run, after every claim: each service stopped, and what
    // of its code ran answered (decision 0277 §9). Gating nothing: a
    // service the daemon did not answer for is said so, and the run goes on.
    let told = &mut |line: &str, patience, answered: &dyn Fn(&str) -> bool| {
        running.told_through(line, patience, answered)
    };
    let answers = measuring::answered(&route, measuring, told, measured);
    // Last: what AppArmor refused at any time of the run, the prober's
    // traffic, every disturbance and every service's stop included.
    let image_said = image_said + &refusals(&mut running, carried)?;
    Ok((image_said, prober_said, disturbed, answers))
}

/// The step of a run that starts the prober, on each of the image's
/// `wires`.
pub(super) fn starting_the_prober(wires: usize) -> String {
    format!(
        "Start the prober on {wires} wire{}",
        if wires == 1 { "" } else { "s" }
    )
}

/// The image's daemon asked, once more, whether `AppArmor` refused anything
/// in this boot (`hardening:apparmor/nothing_denied`), at the end of a run --
/// after every claim, breaker and disturbance and all of the prober's
/// traffic, which a refusal may come of after the claim was first asked
/// (STD-SEC-38: a VM test with any refusal fails). Its line, for the
/// answers, whose last line for a claim is its answer; nothing where the
/// image does not make the claim.
///
/// # Errors
///
/// The image's line to its daemon cannot be written, or it does not answer
/// within an answer's patience.
pub(super) fn refusals(running: &mut Running, carried: &Carried) -> Result<String, Error> {
    let id = atomos_config::expectations::NOTHING_DENIED;
    if !carried
        .claims
        .lines()
        .any(|line| line.split('\t').next() == Some(id))
    {
        return Ok(String::new());
    }
    let line = running.told(&format!("ask {id}"), ANSWERING, |line| {
        answer_told(line, Speaker::Machine).is_some_and(|told| told.id == id)
    })?;
    Ok(line + "\n")
}

impl Carried {
    /// How long the machine is waited for to answer all it claims:
    /// [`ANSWERING`] for the round, and besides the longest the test daemon
    /// gives any one of its claims, read from the claim's argument vector as
    /// the daemon reads it ([`atomos_test_world::patience::patience_of`]):
    /// a claim that runs to its own end still answers, with its own words,
    /// before the harness stops listening -- the last of the order an
    /// attack's bounds are derived in (`atomos_config`'s exhaustion claims;
    /// QA's effect of 2026-12-26 on build17: `exhaustion:fork_bomb` given
    /// 612 s by the daemon, its summary waited for 600 s from boot).
    pub(super) fn answering(&self) -> std::time::Duration {
        ANSWERING
            + self
                .claims
                .lines()
                .map(|line| {
                    atomos_test_world::patience::patience_of(&line.split('\t').collect::<Vec<_>>())
                })
                .max()
                .unwrap_or(atomos_test_world::patience::PATIENCE)
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_qemu::machine::{Card, Network};
    use atomos_secret::SecretBox;
    use atomos_test_world::answer::Speaker;

    use super::super::tests::{wire, wired};

    #[test]
    fn the_answers_are_waited_for_past_the_longest_a_claim_is_given() {
        // QA's effect of 2026-12-26 on build17: exhaustion:fork_bomb was
        // given 612 seconds by the test daemon, 25 seconds after boot, and
        // the harness stopped waiting for the summary at ten minutes.
        // Requirement (the coordinator's of that day): the harness waits
        // for the answers its round's ten minutes and the longest the
        // daemon gives any one claim besides, read as the daemon reads it.
        // Partitions: a claim under a timeout of its own, beside claims
        // under none; claims under none alone. Oracle: timeout(1)'s
        // duration and `--kill-after`, and the daemon's ten seconds more.
        let attack = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\ttimeout\t\
                      --kill-after=20\t642\tbash\t-c\ttrue";
        let plain = "system:hostname/file\t1\tatomos.project.yaml: machines.name:20\tfile\t\
                     /etc/hostname\tgw";
        let given =
            atomos_test_world::patience::patience_of(&attack.split('\t').collect::<Vec<_>>());
        assert_eq!(given.as_secs(), 642 + 20 + 10);
        assert_eq!(
            super::super::tests::wired("", &format!("{plain}\n{attack}\n{plain}\n"), Vec::new())
                .answering(),
            super::super::ANSWERING + given
        );
        assert_eq!(
            super::super::tests::wired("", &format!("{plain}\n"), Vec::new()).answering(),
            super::super::ANSWERING + atomos_test_world::patience::PATIENCE
        );
        assert_eq!(
            super::super::tests::wired("", "", Vec::new()).answering(),
            super::super::ANSWERING + atomos_test_world::patience::PATIENCE
        );
    }

    #[test]
    fn a_machine_beside_the_image_is_started_with_its_own_memory_and_display_and_nothing_handed() {
        // Technique: one machine of the project, described from what its
        // image carries. Oracle: docs/boot/testd.md, a screen line -- the
        // machine started with a display adapter, beside the image as under
        // test -- and docs/cli.md, the project's other machines started as
        // their own tests boot them, with no line to the harness.
        let mut carried = wired("", "", Vec::new());
        carried.display = atomos_qemu::machine::Display::Vga;
        let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
        let disk = Path::new("/run/files.disk.qcow2");
        let stood_in = vec![PathBuf::from("/run/files.data.raw")];
        let nvme = Some(PathBuf::from("/run/files.nvme.raw"));
        let card = Card {
            address: "52:54:00:00:10:02".parse().expect("a hardware address"),
            slot: None,
            network: Network::Stream {
                socket: PathBuf::from("/run/office.wire"),
                listens: false,
            },
            capture: None,
        };
        let machine = super::beside_it(
            ("files", &carried),
            &firmware,
            (disk, atomos_image::sector::Size::Bytes512),
            vec![card],
            (
                None,
                super::qemu::Beside {
                    stood_in: stood_in.clone(),
                    nvme: nvme.clone(),
                },
            ),
        );
        assert_eq!(machine.name, "files");
        assert_eq!(machine.disk, disk);
        assert_eq!(machine.sector, atomos_image::sector::Size::Bytes512);
        assert_eq!(machine.memory, carried.memory);
        assert_eq!(machine.display, atomos_qemu::machine::Display::Vga);
        assert_eq!(machine.clock, super::qemu::Clock::under_test());
        assert_eq!(machine.cards.len(), 1);
        assert_eq!(machine.beside.stood_in, stood_in);
        assert_eq!(machine.beside.nvme, nvme);
        assert!(machine.vault.is_none());
        assert!(machine.handed.is_empty() && machine.credentials.is_empty());
        assert!(!machine.lines.asked && machine.lines.timekeeping.is_none());
    }

    #[test]
    fn a_way_out_is_a_consumer_network_with_an_address_of_its_own() {
        // Technique: partition -- an exposed and an outbound way out, one
        // dialled over PPPoE, another network's. Oracle: the networks file's
        // columns, as the build writes them.
        let networks = "fibre\tconsumer\t192.0.2.2/24\t-\texposed\t-\t-\t-\t-\t-\n\
                        lte\tconsumer\t198.51.100.2/24\t-\toutbound\t-\t-\t-\t-\t-\n\
                        dsl\tconsumer\tpppoe\t-\texposed\t-\t-\t-\t-\t-\n";
        let out = |network| super::way_out(networks, network).expect("networks");
        assert_eq!(
            out("fibre").as_deref(),
            Some("fibre\tconsumer\t192.0.2.2/24\t-\texposed\t-\t-\t-\t-\t-")
        );
        assert!(out("lte").is_some());
        assert_eq!(out("dsl"), None);
        assert_eq!(out("lan"), None);
        // A line of another form is said by its number, never passed over.
        let refused =
            super::way_out(&format!("{networks}lan\tprovider\n"), "fibre").expect_err("no network");
        assert_eq!(
            atomos_error::said(&*refused),
            "line 4 has no column `address`: write it, a tab before it"
        );
    }

    #[test]
    fn a_provider_is_stood_on_a_wire_of_its_own_and_its_password_is_the_vault_s() {
        // Technique: error guessing -- each way a provider cannot be stood
        // in front of its network. Oracle: Q-157's rule, one provider a
        // wire, its password from the vault the test opens.
        let run = Path::new("/var/tmp/run");
        let provider = |network: &str| atomos_config::expectations::wire::Provider {
            network: network.to_owned(),
            account: "gw@isp".to_owned(),
            entry: "isp".to_owned(),
        };
        let said = |carried: &super::Carried| {
            format!(
                "{:#}",
                super::providers(carried, None, run).expect_err("refused")
            )
        };
        let mut nowhere = wired("", "", vec![wire("52:54:00:00:00:02", "lan")]);
        nowhere.providers = vec![provider("fibre")];
        assert_eq!(said(&nowhere), "fibre dials a provider, and is on no wire");
        let mut shared = wired("", "", vec![wire("52:54:00:00:00:02", "fibre")]);
        shared.wires[0].carries.push(("lan".to_owned(), false));
        shared.providers = vec![provider("fibre")];
        assert_eq!(
            said(&shared),
            "fibre dials a provider on a wire that carries 1 more network(s): the provider \
             stands on a wire of its own"
        );
        let mut unopened = wired("", "", vec![wire("52:54:00:00:00:02", "fibre")]);
        unopened.providers = vec![provider("fibre")];
        assert_eq!(
            said(&unopened),
            "fibre dials a provider whose password is in a vault the test does not open: one \
             a TPM opens, or an image fitted for a test already"
        );
    }

    #[test]
    fn the_member_beside_the_image_is_the_first_neighbour_of_its_cluster_but_its_hub() {
        // Technique: partition -- members of the cluster in another order
        // than the neighbours, the hub among them, none beside it, and no
        // cluster. Oracle: decision 0148, a member stopped a while while the
        // hub that pulls the image is asked meanwhile.
        let cluster = ["node2".to_owned(), "node3".to_owned()];
        assert_eq!(
            super::member_of(["gw", "node3", "node2"], &cluster, None),
            Some(1)
        );
        assert_eq!(
            super::member_of(["gw", "node3", "node2"], &cluster, Some("node3")),
            Some(2)
        );
        assert_eq!(super::member_of(["gw", "desk"], &cluster, None), None);
        assert_eq!(super::member_of(["node2"], &[], None), None);
    }

    #[test]
    fn the_project_s_machines_keep_their_files_apart_from_the_image_and_the_prober() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let beside = super::beside(at).expect("made");
        assert_eq!(beside, at.join("beside"));
        let mode = std::fs::metadata(&beside)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{mode:o}");
        // A machine of the project called as the image is: its TPM is not
        // the image's, which the image's start would take away.
        let tpm = |at: &Path| atomos_qemu::tpm::Tpm::named(at, "image.tpm").expect("a name");
        assert_ne!(tpm(&beside).state(), tpm(at).state());
        // Made already: the same.
        assert_eq!(super::beside(at).expect("there"), beside);
        // A run whose directory is a file: said.
        let file = at.join("file");
        std::fs::write(&file, b"").expect("written");
        let refused = atomos_error::said(super::beside(&file).expect_err("no directory").as_ref());
        assert!(refused.starts_with("making "), "{refused}");
    }

    #[test]
    fn every_wire_of_the_image_s_is_on_a_switch_whose_links_its_disturbances_degrade() {
        // Requirement: M3.175 -- every wired segment the image is on runs through
        // a switch of the test's: a wire of its own a switch of two ports, a
        // shared one the segment's, a provider's one patched into the
        // provider's end with the prober beyond it. Technique: scenario over
        // the wire kinds and the refusals; oracle: the sockets' names as the
        // switch names its ports, and the provider's own networks.
        use std::sync::Arc;

        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let carried = wired(
            "",
            "",
            vec![
                wire("52:54:00:00:00:02", "wan"),
                wire("52:54:00:00:00:04", "lan"),
                wire("52:54:00:00:00:06", "dsl"),
            ],
        );
        // Each in a directory of its own below the run's, as a run lays
        // them out.
        let provider = |beyond: bool| {
            let own = at.join(if beyond { "provider2" } else { "provider0" });
            std::fs::create_dir(&own).expect("the provider's directory");
            atomos_provider_simulator::Concentrator::start(
                &own,
                atomos_provider_simulator::Terms {
                    account: "home".to_owned(),
                    password: SecretBox::new(Box::from(b"its password".as_slice())),
                    proof: atomos_provider_simulator::Proof::Pap,
                    beyond,
                },
            )
            .expect("a provider")
        };
        let shared_ends = (
            Network::Datagram {
                local: at.join("lan-0.card.sock"),
                remote: at.join("lan-0.switch.sock"),
            },
            Network::Datagram {
                local: at.join("lan-2.card.sock"),
                remote: at.join("lan-2.switch.sock"),
            },
        );
        let shared = std::collections::BTreeMap::from([(1, shared_ends.clone())]);
        let providers = [(2, provider(true))];
        let conditions = Arc::new(super::Conditions::default());
        let (own, plugged) = super::plugged(&carried, (&providers, &shared), at, &conditions)
            .expect("every wire plugged");
        assert_eq!(own.len(), 2, "the wan's and the dsl's");
        let port = |name: &str, end: &str| at.join(format!("{name}.{end}.sock"));
        let ends = |name: &str| Network::Datagram {
            local: port(name, "card"),
            remote: port(name, "switch"),
        };
        assert_eq!(plugged[0], (ends("wire.0-0"), ends("wire.0-1")));
        assert_eq!(plugged[1], shared_ends);
        assert_eq!(
            plugged[2],
            (
                ends("wire.2-0"),
                providers[0].1.beyond().expect("a world beyond").clone()
            )
        );
        // The provider's end is the switch's to bind: where it sends.
        let atomos_qemu::machine::Network::Datagram { local, .. } = providers[0].1.card() else {
            unreachable!("a provider's card is a datagram end");
        };
        assert!(local.exists(), "{}", local.display());
        drop(own);

        // A provider that stands for no world beyond it, and a run with no
        // directory: refused, saying which wire.
        let lonely = [(0, provider(false))];
        let one = wired("", "", vec![wire("52:54:00:00:00:02", "dsl")]);
        let refused =
            super::plugged(&one, (&lonely, &shared), at, &conditions).expect_err("no world beyond");
        assert_eq!(
            refused.to_string(),
            "the provider on its wire 0 stands for no world"
        );
        let refused = super::plugged(
            &one,
            (&[], &std::collections::BTreeMap::new()),
            &at.join("missing"),
            &conditions,
        )
        .expect_err("no directory");
        assert_eq!(refused.to_string(), "starting the switch on its wire 0");
    }

    #[test]
    fn the_prober_has_a_card_on_each_of_the_image_s_wires_and_beyond_them() {
        // On each wire, the prober's card at the address the wire names,
        // plugged where the wire's switch has its port -- or beyond a
        // provider -- and after them the cards beyond the image's wires, as
        // they are.
        let carried = wired(
            "",
            "",
            vec![
                wire("52:54:00:00:00:02", "wan"),
                wire("52:54:00:00:00:04", "lan"),
            ],
        );
        let switched = |port: &str| Network::Datagram {
            local: PathBuf::from(format!("/run/{port}.card.sock")),
            remote: PathBuf::from(format!("/run/{port}.switch.sock")),
        };
        let plugged = [
            (switched("wan-0"), switched("wan-1")),
            (switched("ours"), switched("theirs")),
        ];
        let beyond = [Card {
            address: super::address("52:54:00:00:00:06").expect("an address"),
            slot: None,
            network: switched("beyond"),
            capture: None,
        }];
        let cards = super::probers_cards(
            &carried,
            &super::Wiring {
                plugged: &plugged,
                beyond: &beyond,
            },
        )
        .expect("the plan's addresses");
        let seen: Vec<(String, &Network)> = cards
            .iter()
            .map(|card| (card.address.to_string(), &card.network))
            .collect();
        assert_eq!(
            seen,
            [
                ("52:54:00:00:00:02".to_owned(), &switched("wan-1")),
                ("52:54:00:00:00:04".to_owned(), &switched("theirs")),
                ("52:54:00:00:00:06".to_owned(), &switched("beyond")),
            ]
        );
        assert!(
            cards
                .iter()
                .all(|card| card.slot.is_none() && card.capture.is_none())
        );
        // A plan of another rule than the description's: said.
        let refused = atomos_error::said(
            super::address("52:54:00:00:00:0G")
                .expect_err("no address")
                .as_ref(),
        );
        assert!(
            refused.starts_with("\"52:54:00:00:00:0G\" is no hardware address"),
            "{refused}"
        );
    }

    /// What `machine` tells QEMU, one argument a line and its run's
    /// directory `run` said as `<run>`, held to the golden copy `case` in
    /// `tests/golden/machine/`; `ATOMOS_BLESS=1` writes it again, for its
    /// diff to be read. What each copy changed of the command lines before
    /// the description is in that directory's README.
    #[track_caller]
    fn golden(case: &str, run: &Path, machine: &atomos_qemu::machine::Machine) {
        let run = run.display().to_string();
        let mut written = machine
            .arguments()
            .expect("a machine QEMU can be told of")
            .join("\n")
            .replace(&run, "<run>");
        written.push('\n');
        atomos_testkit::golden::held(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/machine")
                .join(case),
            written,
        );
    }

    #[test]
    fn the_prober_s_start_names_its_wires_in_the_singular_or_the_plural() {
        assert_eq!(super::starting_the_prober(1), "Start the prober on 1 wire");
        assert_eq!(super::starting_the_prober(3), "Start the prober on 3 wires");
    }

    #[test]
    fn the_image_alone_is_started_from_its_disk_in_the_sectors_it_is_laid_out_in() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let carried = wired("", "", vec![wire("52:54:00:a1:00:00", "wan")]);
        let switched = |port: &str| Network::Datagram {
            local: run.join(format!("wire.0-{port}.card.sock")),
            remote: run.join(format!("wire.0-{port}.switch.sock")),
        };
        let plugged = [(switched("0"), switched("1"))];
        let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
        let image_disk = run.join("image.disk.qcow2");
        // Without a prober, the image alone, from a disk laid out in
        // 4096-byte sectors and presented in them (decision 0133).
        let (alone, none) = super::machines(
            &carried,
            (run, &firmware),
            (
                (&image_disk, atomos_image::sector::Size::Bytes4096),
                None,
                Vec::new(),
            ),
            None,
            (
                super::Wiring {
                    plugged: &plugged,
                    beyond: &[],
                },
                None,
                false,
            ),
        )
        .expect("the image alone");
        assert!(none.is_none(), "no prober");
        assert_eq!(alone.sector, atomos_image::sector::Size::Bytes4096);
        assert_eq!(
            alone.cards[0].network,
            switched("0"),
            "on its wire's switch"
        );
        // A card whose address is no hardware address: no machine is told
        // to QEMU -- the plan holds another rule than the description's.
        let garbled = wired(
            "",
            "",
            vec![super::plan::Wire {
                card: "52:54:00".to_owned(),
                ..wire("52:54:00:a1:00:00", "wan")
            }],
        );
        assert!(
            super::machines(
                &garbled,
                (run, &firmware),
                (
                    (&image_disk, atomos_image::sector::Size::Bytes4096),
                    None,
                    Vec::new(),
                ),
                None,
                (
                    super::Wiring {
                        plugged: &plugged,
                        beyond: &[],
                    },
                    None,
                    false,
                ),
            )
            .is_err(),
            "a card of no hardware address"
        );
    }

    #[test]
    fn the_image_and_the_prober_are_told_to_qemu_as_their_golden_copies_say() {
        // As a run describes them: the image on a wire it is bound to by
        // its card's address, through a switch of its own, and one bound to
        // a slot, which another machine shares through a switch; every frame
        // of its cards kept; its vault
        // opened by a credential, the claims left out another; a line to its
        // daemon; a disk stood in for a file system it mounts. And the
        // prober on the other end of each wire, handed what it asks by.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let mut carried = wired(
            "",
            "",
            vec![
                wire("52:54:00:a1:00:00", "wan"),
                super::plan::Wire {
                    placed: super::plan::Placed::Slot(0x10),
                    card: "52:54:00:a0:00:00".to_owned(),
                    ..wire("52:54:00:a1:00:01", "lan")
                },
            ],
        );
        carried.mounts = vec![atomos_config::expectations::wire::StandIn {
            by_uuid: false,
            name: "atomos-work".to_owned(),
            subvolume: None,
            path: "/srv/work".to_owned(),
        }];
        let switched = |name: &str, port: &str| Network::Datagram {
            local: run.join(format!("{name}-{port}.card.sock")),
            remote: run.join(format!("{name}-{port}.switch.sock")),
        };
        let plugged = [
            (switched("wire.0", "0"), switched("wire.0", "1")),
            (switched("lan", "0"), switched("lan", "1")),
        ];
        let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
        let (image_disk, prober_disk) =
            (run.join("image.disk.qcow2"), run.join("prober.disk.qcow2"));
        let credential = run.join("vault.credential");
        let (image, prober) = super::machines(
            &carried,
            (run, &firmware),
            (
                (&image_disk, atomos_image::sector::Size::Bytes512),
                Some(super::qemu::Opened::Credential(&credential)),
                vec![run.join("left-out.credential")],
            ),
            Some((&prober_disk, &firmware, "image", super::Beside::default())),
            (
                super::Wiring {
                    plugged: &plugged,
                    beyond: &[],
                },
                None,
                true,
            ),
        )
        .expect("both machines");
        let mut image = image;
        image.clock = super::qemu::Clock::Real;
        image.beside = carried
            .disks(run, "image", "the image")
            .expect("its stand-in, and no floor");
        // Started in the run's directory, its files in `at`: the run's own,
        // or the directory beside it of the project's other machines.
        let described = |machine: &super::qemu::Machine<'_>, at: &Path| {
            let tpm =
                atomos_qemu::tpm::Tpm::named(at, &format!("{}.tpm", machine.name)).expect("a name");
            machine.described(run, at, &at.join(format!("{}.vars.fd", machine.name)), &tpm)
        };
        golden("image-under-test", run, &described(&image, run));
        golden("prober", run, &described(&prober.expect("a prober"), run));
        // A machine of the project's beside it is told as the image is,
        // from what it is: on the virtual clock, its passphrase typed at its
        // console, nothing of its frames kept, and no line to its daemon.
        let line = SecretBox::new(Box::from("its passphrase"));
        let neighbour = super::qemu::Machine {
            name: "files",
            clock: super::qemu::Clock::Virtual,
            vault: Some(super::qemu::Opened::Typed(&line)),
            credentials: Vec::new(),
            lines: super::qemu::Lines::default(),
            cards: vec![Card {
                capture: None,
                ..image.cards[1].clone()
            }],
            ..image
        };
        golden(
            "neighbour",
            run,
            &described(&neighbour, &run.join("beside")),
        );
    }

    #[test]
    fn a_neighbour_s_way_out_is_a_network_the_internet_is_behind_that_it_joins() {
        let networks = "lan\tprovider\t192.168.42.1/24\t42\t-\t-\t52:54:00:00:42:03\ttagged\t-\t-\n\
                        fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t1\n\
                        dsl\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:41:02\tuntagged\t-\t2\n\
                        office\tconsumer\tdhcp\t-\t-\t-\t52:54:00:00:41:03\tuntagged\t-\t-\n";
        assert_eq!(
            super::way_out(networks, "fibre")
                .expect("networks")
                .as_deref(),
            networks.lines().nth(1),
            "joined by DHCP"
        );
        // A session it dials is not stood for beside it; a network the
        // internet is not behind is no way out; a network it runs neither.
        for network in ["dsl", "office", "lan", "lte"] {
            assert_eq!(
                super::way_out(networks, network).expect("networks"),
                None,
                "{network}"
            );
        }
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
        assert_eq!(
            super::run_beside(&[]).expect("none beside"),
            std::collections::BTreeSet::new()
        );
        neighbour.carried.networks = "lan\tprovider\t192.168.42.1/24\t-\t-\t-\t-\t-\t-\t-\n\
                                      fibre\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t1\n"
            .to_owned();
        assert_eq!(
            super::run_beside(std::slice::from_ref(&neighbour)).expect("read"),
            std::collections::BTreeSet::from(["lan"])
        );
        neighbour.carried.networks.push_str("lte\tconsumer\tdhcp\n");
        let refused =
            super::run_beside(std::slice::from_ref(&neighbour)).expect_err("a wrong line");
        assert_eq!(
            refused.to_string(),
            "db2: its networks, line 3 has no column `vlan`: write it, a tab before it"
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

    #[test]
    fn a_machine_is_disturbed_only_once_every_claim_of_its_held() {
        let held = "TESTD ok system:hostname/live [hostname:4]\n\
                    TESTD probed failed services:ntp/dmz [networks.role:31]\tno answer\n";
        assert!(!super::failed(held, Speaker::Machine));
        assert!(super::failed(held, Speaker::Prober));
        assert!(!super::failed("", Speaker::Machine));
        // Not judged is no pass either: nothing is disturbed after it.
        let unjudged = "TESTD ok system:hostname/live [hostname:4]\n\
                        TESTD unjudged exhaustion:log_flood [exhaustion:-]\tnot made\n";
        assert!(super::failed(unjudged, Speaker::Machine));
        let time = [super::Disturbance::Time];
        let all_held = "TESTD ok system:hostname/live [hostname:4]\n";
        assert!(super::disturbs(&time, (all_held, "")));
        let failed = "TESTD failed system:hostname/live [hostname:4]\tno\n";
        assert!(!super::disturbs(&time, (failed, "")));
        assert!(!super::disturbs(&time, (all_held, held)));
        assert!(!super::disturbs(&[], (all_held, "")));
    }

    #[test]
    fn a_provider_stands_alone_on_a_wire_with_a_password_the_test_opens() {
        let provider = |network: &str| atomos_config::expectations::wire::Provider {
            network: network.to_owned(),
            account: "ada".to_owned(),
            entry: "dsl_password".to_owned(),
        };
        let refused = |carried: &super::Carried| {
            let error = super::providers(carried, None, Path::new("/nonexistent"))
                .expect_err("no provider stands");
            atomos_error::said(error.as_ref())
        };
        let mut carried = wired("", "", vec![wire("52:54:00:00:00:02", "wan")]);
        assert!(
            super::providers(&carried, None, Path::new("/nonexistent"))
                .is_ok_and(|stood| stood.is_empty()),
            "none dialled, none stands"
        );
        carried.providers = vec![provider("dsl")];
        assert!(
            refused(&carried).contains("dsl dials a provider, and is on no wire"),
            "{}",
            refused(&carried)
        );
        carried.providers = vec![provider("wan")];
        assert!(
            refused(&carried).contains("does not open"),
            "{}",
            refused(&carried)
        );
        // A vault the test opens: without the provider's password, and
        // with it -- the provider standing in front of the wire, in a
        // directory of its own in the run's.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let passphrase: SecretBox<str> = SecretBox::from(String::from("a test's own"));
        let vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        let mut shadow = super::Shadow {
            written: String::new(),
            passphrase,
            way: atomos_config::schema::vault::Unlock::Hypervisor,
            vault,
        };
        let missing = super::providers(&carried, Some(&shadow), temporary.path())
            .expect_err("no password in the vault");
        assert!(
            atomos_error::said(missing.as_ref())
                .contains("the password of wan's provider, \"dsl_password\" in the vault"),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        shadow
            .vault
            .put(
                "dsl_password",
                &SecretBox::new(Box::new(b"sesame".to_vec())),
            )
            .expect("kept");
        let stood =
            super::providers(&carried, Some(&shadow), temporary.path()).expect("a provider stands");
        assert_eq!(
            stood.iter().map(|(wire, _)| *wire).collect::<Vec<_>>(),
            [0],
            "in front of the wire that carries wan"
        );
        assert!(temporary.path().join("provider0").is_dir());
        drop(stood);
        carried.wires[0].carries.push(("lan".to_owned(), false));
        assert!(
            refused(&carried).contains("on a wire that carries 1 more network(s)"),
            "{}",
            refused(&carried)
        );
    }

    /// `then` handed the boot of `image`, called `gw.efi` at `path`, beside
    /// `neighbours`, found by the prober as `found`, its keys `own`, its run
    /// in `run` and its machines started by `launcher`.
    fn booting<T>(
        (image, path): (&super::Carried, &Path),
        (neighbours, found, own): (
            &[super::super::Neighbour],
            super::super::Found<'_>,
            &super::super::enrolling::Enrolled,
        ),
        (run, launcher): (&Path, &dyn super::qemu::Launcher),
        then: impl FnOnce(&super::Boot<'_>) -> T,
    ) -> T {
        let unbroken = std::collections::BTreeMap::new();
        let recorder = crate::testing::record::Recorder::new(
            None,
            crate::testing::record::Subject::new("gw", (path, None, None), run),
            "",
        );
        then(&super::Boot {
            path,
            display: "gw.efi",
            carried: image,
            root: run,
            testd: super::super::fixtures::Daemon::of(&[], &[]),
            shadow: None,
            prober: None,
            keys: super::Beside::default(),
            enrolled: own,
            memory: None,
            capture: false,
            neighbours,
            found,
            unbroken: &unbroken,
            recorder: &recorder,
            launcher,
        })
    }

    /// Verifies: REQ-TEST-872. Technique: partition. Oracle: specification.
    #[test]
    fn a_neighbour_that_opens_its_vault_at_boot_with_no_passphrase_beside_it_never_starts() {
        // A machine of the project whose vault is opened at boot -- by its
        // TPM, or typed -- with nothing beside it that has its passphrase:
        // refused, naming it, before it is started, and no credential is
        // written for it.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let (uki_of, _) = super::super::tests::an_image_carrying(run, "storage:imported/data\n");
        let path = run.join("image.efi");
        std::fs::write(&path, uki_of("")).expect("written");
        let mut carried = super::super::carried(&path).expect("carried");
        carried.fitted = true;
        carried.vault = Some(atomos_config::schema::vault::Unlock::Tpm);
        let keys = tempfile::tempdir().expect("a keys directory");
        crate::testing::enrolling::tests::a_db_key(keys.path());
        let enrolled =
            || super::super::enrolling::enrolled(Some(keys.path()), "keeper").expect("enrolled");
        let neighbours = [super::super::Neighbour {
            name: "keeper".to_owned(),
            carried,
            path: path.clone(),
            passphrase: None,
            another: false,
            fixtures: Vec::new(),
            enrolled: enrolled(),
        }];
        let image = wired("", "", Vec::new());
        let at = super::beside(run).expect("made");
        let besides = super::Besides {
            cards: vec![Vec::new()],
            ..super::Besides::default()
        };
        let refused = booting(
            (&image, &path),
            (&neighbours, super::super::Found::default(), &enrolled()),
            (run, &super::super::Qemu),
            |boot| boot.neighbours_started(run, &at, &besides).map(drop),
        )
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "keeper opens its vault at boot, and nothing beside it has its passphrase"
        );
        assert!(
            !at.join("keeper.vault.credential").exists(),
            "no credential written"
        );
    }

    /// Verifies: REQ-TEST-872. Technique: scenario. Oracle: specification.
    /// The project's test world (docs/planning/
    /// the-project-test-world.md, step 3) and Q-170 -- each of the project's
    /// other machines is started beside the image as its own test boots it:
    /// made for a test where it ships, booted as it is where it is made for
    /// one already, its vault opened by its own passphrase handed as its
    /// hypervisor would; one that cannot be started is said by its name.
    /// Technique: scenario -- a machine of each kind, standing in on its
    /// line -- and error guessing. Oracle: the machines started, by name,
    /// and the credential its vault is opened by, which only its own test's
    /// files hold.
    #[test]
    fn the_project_s_other_machines_start_beside_the_image_as_their_own_tests_boot_them() {
        use super::super::qemu::tests::StandIns;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let (uki_of, _) = super::super::tests::an_image_carrying(run, "");
        let path = run.join("image.efi");
        std::fs::write(&path, uki_of("")).expect("written");
        // Its build's record, keeping what the daemon links: the image
        // that ships is made into one a test boots.
        super::super::building::tests::recorded_keeping(
            &path,
            &super::super::building::tests::KEEPING,
            &[],
        );
        let keys = run.join("keys");
        std::fs::create_dir(&keys).expect("a keys directory");
        crate::testing::enrolling::tests::a_db_key(&keys);
        let enrolled =
            |name: &str| super::super::enrolling::enrolled(Some(&keys), name).expect("enrolled");
        let beside = |name: &str, fitted: bool, opened: bool| {
            let mut carried = super::super::carried(&path).expect("carried");
            carried.fitted = fitted;
            carried.image.uki =
                crate::testing::enrolling::tests::an_image_saying("quiet lockdown=integrity");
            carried.vault = opened.then_some(atomos_config::schema::vault::Unlock::Hypervisor);
            super::super::Neighbour {
                name: name.to_owned(),
                carried,
                path: path.clone(),
                passphrase: opened.then(|| SecretBox::from(String::from("its own"))),
                another: false,
                fixtures: Vec::new(),
                enrolled: enrolled(name),
            }
        };
        let neighbours = [beside("keeper", true, true), beside("files", false, false)];
        let image = wired("", "", Vec::new());
        let besides = super::Besides {
            cards: vec![Vec::new(), Vec::new()],
            ..super::Besides::default()
        };
        let at = super::beside(run).expect("made");
        let both = StandIns::new()
            .with("keeper", &[], |_| Vec::new())
            .with("files", &[], |_| Vec::new());
        let started = booting(
            (&image, &path),
            (&neighbours, super::super::Found::default(), &enrolled("gw")),
            (run, &both),
            |boot| boot.neighbours_started(run, &at, &besides),
        )
        .expect("both started");
        assert_eq!(started.len(), 2);
        drop(started);
        assert_eq!(both.starts(), ["keeper", "files"]);
        assert!(at.join("keeper.vault.credential").is_file());
        assert!(!at.join("files.vault.credential").exists());
        // One nothing can start: said by its name, as the run says it -- in
        // a run of its own, where no credential was handed yet.
        let again = run.join("again");
        std::fs::create_dir(&again).expect("made");
        let at = super::beside(&again).expect("made");
        let keeper_alone = StandIns::new().with("keeper", &[], |_| Vec::new());
        let refused = booting(
            (&image, &path),
            (&neighbours, super::super::Found::default(), &enrolled("gw")),
            (&again, &keeper_alone),
            |boot| boot.neighbours_started(&again, &at, &besides).map(drop),
        )
        .expect_err("files has no stand-in");
        assert_eq!(keeper_alone.starts(), ["keeper"]);
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "starting files beside it: no machine stands in for files"
        );
    }

    /// The machine `name` as a run describes it, with `cards` cards: what a
    /// stand-in is started for.
    fn described<'f>(
        name: &'f str,
        cards: usize,
        firmware: &'f super::qemu::Firmware,
    ) -> super::qemu::Machine<'f> {
        super::qemu::Machine {
            name,
            cards: (0..cards)
                .map(|index| Card {
                    address: format!("52:54:00:00:00:{index:02x}")
                        .parse()
                        .expect("a hardware address"),
                    slot: None,
                    network: Network::Stream {
                        socket: PathBuf::from(format!("/run/{name}-{index}.sock")),
                        listens: false,
                    },
                    capture: None,
                })
                .collect(),
            ..super::super::qemu::tests::gateway(firmware)
        }
    }

    /// What both machines said of a boot of `carried` in `run`, started by
    /// `machines`: the image, and the prober `with_prober`, each with
    /// `cards` cards, asked as a run of `atomos test` asks them, nothing
    /// disturbed and nothing measured.
    fn asked_of(
        carried: &super::Carried,
        run: &Path,
        machines: &dyn super::qemu::Launcher,
        (cards, with_prober): (usize, bool),
    ) -> super::Said {
        let firmware = super::qemu::Firmware::enforcing_unread(Vec::new());
        let (image, prober) = (
            described("image", cards, &firmware),
            described("prober", cards, &firmware),
        );
        let output = atomos_output::Output::new(false);
        let mut windows = super::Windows::default();
        super::asked_by_both(
            &output,
            ("gw.efi", &[], &std::collections::BTreeMap::new(), None),
            carried,
            (run, &mut windows),
            (machines, &image, with_prober.then_some(&prober)),
            (&[], &super::Conditions::default(), None),
            None,
        )
        .expect("asked")
    }

    /// Verifies: REQ-TEST-870, STD-SEC-38. Technique: scenario. Oracle: specification.
    /// docs/cli.md's `atomos test` and STD-SEC-38 -- an image tested alone is
    /// started, its answers waited for to its summary, and asked at the end
    /// whether `AppArmor` refused anything in its boot. Technique: scenario
    /// against a machine standing in on its daemon's line. Oracle: the
    /// daemon's protocol (docs/boot/testd.md, "Asked on its line"): its
    /// round, then the one claim asked of it, and nothing of a prober.
    #[test]
    fn an_image_tested_alone_is_asked_its_round_and_at_the_end_what_apparmor_refused() {
        use super::super::qemu::tests::BOOTED;
        use super::super::qemu::tests::StandIns;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let claims = format!(
            "system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n\
             {}\t1\thardening:-\tapparmor-quiet\n",
            atomos_config::expectations::NOTHING_DENIED
        );
        let carried = wired("", &claims, Vec::new());
        let round = [
            "TESTD ok system:hostname/live [hostname:4]",
            "TESTD summary 1 answered",
        ];
        let machines = StandIns::new().with("image", &round, |line| {
            vec![format!(
                "TESTD ok {} [hardening:-]",
                line.trim_start_matches("ask ")
            )]
        });
        let (image_said, prober_said, disturbed, answers) =
            asked_of(&carried, temporary.path(), &machines, (0, false));
        assert_eq!(
            image_said,
            format!(
                "{BOOTED}{}\n{}\nTESTD ok {} [hardening:-]\n",
                round[0],
                round[1],
                atomos_config::expectations::NOTHING_DENIED
            )
        );
        assert_eq!(prober_said, "");
        assert!(disturbed.is_empty() && answers.is_empty());
        assert_eq!(
            machines.heard("image"),
            [format!(
                "ask {}",
                atomos_config::expectations::NOTHING_DENIED
            )]
        );
    }

    /// Verifies: REQ-TEST-870. Technique: scenario. Oracle: specification.
    /// docs/cli.md's `atomos test`, Q-186 and the SYN proxy's floods (roadmap
    /// M5.175) -- the prober is started first and stands on its wires, the
    /// image answers its round, the prober its own, then the operator's
    /// tests the image left to it, once each, and each flood it held asked
    /// again between two counts of the image's connection table.
    /// Technique: scenario against both machines standing in on their
    /// daemons' lines. Oracle: the daemon's protocol: what each was told,
    /// in order, and the prober's lines the run keeps -- its round, then
    /// its answers.
    #[test]
    fn the_prober_stands_first_and_asks_its_round_the_operator_s_tests_and_each_flood() {
        use super::super::qemu::tests::BOOTED;
        use super::super::qemu::tests::StandIns;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let claims = "system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n\
                      tests:page\t4\ttests.page:15\thttp\tlan\tlan\thttp://x/\t200\t10\tGET\t-\t-\t-\n\
                      firewall:syn/lan\t4\tfirewall:9\tport-open\tlan\ttcp/22\tsynproxied\n";
        let carried = wired("", claims, vec![wire("52:54:00:00:00:02", "lan")]);
        let round = [
            "TESTD probing: on every wire",
            "TESTD probed ok firewall:syn/lan [firewall:9]",
            "TESTD probed summary 1 answered",
        ];
        let machines = StandIns::new()
            .with(
                "image",
                &[
                    "TESTD ok system:hostname/live [hostname:4]",
                    "TESTD elsewhere tests:page [tests.page:15]\tthe prober asks it",
                    "TESTD elsewhere firewall:syn/lan [firewall:9]\ta port is answered from a \
                     network",
                    "TESTD summary 1 answered, 2 elsewhere",
                ],
                |_| vec!["TESTD tracked 10 65536".to_owned()],
            )
            .with("prober", &round, |line| {
                let id = line.trim_start_matches("ask ");
                let origin = if id == "tests:page" {
                    "tests.page:15"
                } else {
                    "firewall:9"
                };
                vec![format!("TESTD probed ok {id} [{origin}]")]
            });
        let (_, prober_said, disturbed, _) =
            asked_of(&carried, temporary.path(), &machines, (1, true));
        assert_eq!(
            prober_said,
            format!(
                "{BOOTED}{}\n{}\n{}\nTESTD probed ok tests:page [tests.page:15]\n",
                round[0], round[1], round[2]
            ),
            "a flood that held and filled no table adds nothing"
        );
        assert!(disturbed.is_empty());
        assert_eq!(machines.heard("image"), ["tracked", "tracked"]);
        assert_eq!(
            machines.heard("prober"),
            ["ask tests:page", "ask firewall:syn/lan"]
        );
    }

    /// A machine of the project called `name`, beside the image: carrying
    /// `networks` and `world`, its image's keys those in `keys`, and
    /// whether it is another device of the class under test.
    fn neighbour(
        name: &str,
        (networks, world): (&str, &str),
        keys: &Path,
        another: bool,
    ) -> super::super::Neighbour {
        let mut carried = wired(networks, "", Vec::new());
        carried.world = world.to_owned();
        super::super::Neighbour {
            name: name.to_owned(),
            carried,
            path: PathBuf::from(format!("/run/{name}.efi")),
            passphrase: None,
            another,
            fixtures: Vec::new(),
            enrolled: super::super::enrolling::enrolled(Some(keys), name).expect("enrolled"),
        }
    }

    /// The image's two wires: `wan`, its own, and `lan`, which `router`
    /// shares with it.
    fn gateway_s_wires() -> Vec<super::plan::Wire> {
        let mut wan = wire("52:54:00:00:00:02", "wan");
        wan.card = "52:54:00:00:00:01".to_owned();
        let mut lan = wire("52:54:00:00:00:04", "lan");
        lan.card = "52:54:00:00:00:03".to_owned();
        vec![wan, lan]
    }

    /// A router's networks: `lan`, which it runs, and `fibre`, its way out
    /// the internet is behind, each on a card of its own.
    const ROUTER: &str = "lan\tprovider\t192.168.42.1/24\t-\t-\t-\t52:54:00:00:41:03\tuntagged\t-\t-\n\
                          fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t1\n";

    /// A directory of keys of the test's own in `run`, its db key made.
    fn keys_in(run: &Path) -> PathBuf {
        let keys = run.join("keys");
        std::fs::create_dir(&keys).expect("a keys directory");
        crate::testing::enrolling::tests::a_db_key(&keys);
        keys
    }

    /// Verifies: REQ-TEST-872. Technique: scenario. Oracle: specification.
    /// The project's test world (docs/planning/
    /// the-project-test-world.md, step 2) -- every segment a neighbour is
    /// on runs through a switch of the test's: the image's card and the
    /// prober's on one it shares, the prober standing as the world on a
    /// neighbour's way out the image is not on (Q-330), and a segment of
    /// the image's alone left to its own wire's switch. Technique: scenario
    /// over the three kinds of segment. Oracle: the switch's ports as it
    /// names their sockets, the neighbour's cards by the addresses its
    /// networks bind, and the networks it runs.
    #[test]
    fn the_project_s_machines_are_wired_beside_the_image_on_the_segments_they_share() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let keys = keys_in(run);
        let own = super::super::enrolling::enrolled(Some(&keys), "gw").expect("enrolled");
        let image = wired("", "", gateway_s_wires());
        let router = neighbour(
            "router",
            (ROUTER, "clock\tsth1.nts.netnod.se\n"),
            &keys,
            false,
        );
        let conditions = std::sync::Arc::new(super::Conditions::default());
        let path = run.join("gw.efi");
        let besides = booting(
            (&image, &path),
            (
                std::slice::from_ref(&router),
                super::super::Found::default(),
                &own,
            ),
            (run, &super::super::Qemu),
            |boot| boot.beside_it(run, &[], &conditions),
        )
        .expect("wired");
        let ends = |port: &str| Network::Datagram {
            local: run.join(format!("{port}.card.sock")),
            remote: run.join(format!("{port}.switch.sock")),
        };
        // The lan's and the fibre's; the wan is the image's alone.
        assert_eq!(besides.switches.len(), 2);
        assert_eq!(
            besides.shared,
            std::collections::BTreeMap::from([(1, (ends("lan-0"), ends("lan-2")))]),
            "the image's lan on the segment's switch, the prober's card at its last port"
        );
        let cards: Vec<(String, &Network)> = besides.cards[0]
            .iter()
            .map(|card| (card.address.to_string(), &card.network))
            .collect();
        assert_eq!(
            cards,
            [
                ("52:54:00:00:41:03".to_owned(), &ends("lan-1")),
                ("52:54:00:00:41:01".to_owned(), &ends("fibre-0")),
            ]
        );
        assert!(
            besides.cards[0]
                .iter()
                .all(|card| card.slot.is_none() && card.capture.is_none())
        );
        // The prober as the world on the router's way out.
        assert_eq!(
            besides.world_networks,
            ROUTER
                .lines()
                .nth(1)
                .map(|line| format!("{line}\n"))
                .expect("its way out")
        );
        assert_eq!(besides.world_cards.len(), 1);
        let world = &besides.world_cards[0];
        assert_eq!(world.network, ends("fibre-1"));
        assert_eq!(
            besides.world_wires,
            format!("fibre\t{}\tuntagged\n", world.address)
        );
        // The lan, which the router runs, the image found there by its
        // name; and the router's clock beside the image's world.
        assert_eq!(besides.provided, "lan\tgw.efi\n");
        assert_eq!(besides.world, "clock\tsth1.nts.netnod.se\n");
        assert_eq!(besides.certified, ["sth1.nts.netnod.se"]);
        drop(besides);
        // Alone, nothing is beside it, and no switch is started.
        let alone = booting(
            (&image, &path),
            (&[], super::super::Found::default(), &own),
            (run, &super::super::Qemu),
            |boot| boot.beside_it(run, &[], &conditions),
        )
        .expect("nothing to wire");
        assert!(alone.switches.is_empty() && alone.shared.is_empty() && alone.cards.is_empty());
    }

    /// Every machine's wires, as a boot plans them: the image's first, as
    /// `gw`, then each of `others` by the networks it carries.
    fn every_machine_s_wires<'n>(
        image: &super::Carried,
        others: &'n [super::super::Neighbour],
    ) -> Vec<(&'n str, Vec<super::plan::Wire>)> {
        std::iter::once(("gw", image.wires.clone()))
            .chain(others.iter().map(|other| {
                let bindings = atomos_config::expectations::wire::bindings(&other.carried.networks)
                    .expect("bindings");
                (
                    other.name.as_str(),
                    super::plan::wires(&bindings).expect("wires"),
                )
            }))
            .collect()
    }

    /// Verifies: REQ-TEST-872. Technique: partition. Oracle: specification.
    /// Q-273 -- the prober finds the image on a network a
    /// neighbour runs by the name it is answered by there, a class's device
    /// by its card, and beside it another device of its class. Technique:
    /// partition over how the image is found. Oracle: the prober's
    /// `provided` file as docs/boot/testd.md reads it: the network, how the
    /// image is found, the other device's card.
    #[test]
    fn a_network_the_image_runs_beside_a_neighbour_is_handed_with_the_name_it_is_found_by() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let keys = keys_in(run);
        let own = super::super::enrolling::enrolled(Some(&keys), "gw").expect("enrolled");
        let image = wired("", "", gateway_s_wires());
        let path = run.join("gw.efi");
        let provided = |others: &[super::super::Neighbour], found| {
            booting(
                (&image, &path),
                (others, found, &own),
                (run, &super::super::Qemu),
                |boot| {
                    boot.provided(&every_machine_s_wires(&image, others))
                        .expect("provided")
                },
            )
        };
        let router = [neighbour("router", (ROUTER, ""), &keys, false)];
        let named = super::super::Found {
            named: Some("gw.office.example"),
            class: false,
        };
        assert_eq!(provided(&router, named), "lan\tgw.office.example\n");
        // A class's device, found by its card; another of its class beside
        // it, found by its own on the same network.
        let sensor = |networks: &str| neighbour("sensor2", (networks, ""), &keys, true);
        let class = [
            neighbour("router", (ROUTER, ""), &keys, false),
            sensor("lan\tconsumer\tdhcp\t-\t-\t-\t52:54:00:00:51:01\tuntagged\t-\t-\n"),
        ];
        let by_card = super::super::Found {
            named: None,
            class: true,
        };
        assert_eq!(
            provided(&class, by_card),
            "lan\t52:54:00:00:00:03\t52:54:00:00:51:01\n"
        );
        // Another device that is not on the network: none beside it.
        let elsewhere = [
            neighbour("router", (ROUTER, ""), &keys, false),
            sensor("iot\tconsumer\tdhcp\t-\t-\t-\t52:54:00:00:51:01\tuntagged\t-\t-\n"),
        ];
        assert_eq!(
            provided(&elsewhere, super::super::Found::default()),
            "lan\tgw.efi\n"
        );
    }

    /// Verifies: REQ-TEST-872. Technique: fault-injection. Oracle: specification.
    /// The project's test world refuses what a switch would
    /// have to be told about, naming the machine (`plan::segments`), and
    /// what the test does not boot beside a provider yet. Technique: error
    /// guessing, one refusal each. Oracle: the messages of the networks
    /// file's reader, of the plan, and the boot's own.
    #[test]
    fn a_world_beside_the_image_that_cannot_be_wired_is_said_naming_its_machine() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let keys = keys_in(run);
        let own = super::super::enrolling::enrolled(Some(&keys), "gw").expect("enrolled");
        let image = wired("", "", gateway_s_wires());
        let path = run.join("gw.efi");
        let conditions = std::sync::Arc::new(super::Conditions::default());
        let refused =
            |networks: &str,
             at: &Path,
             providers: &[(usize, atomos_provider_simulator::Concentrator)]| {
                let router = [neighbour("router", (networks, ""), &keys, false)];
                let error = booting(
                    (&image, &path),
                    (&router, super::super::Found::default(), &own),
                    (run, &super::super::Qemu),
                    |boot| boot.beside_it(at, providers, &conditions).map(drop),
                )
                .expect_err("refused");
                atomos_error::said(error.as_ref())
            };
        let unread = refused("lan\tprovider\n", run, &[]);
        assert!(unread.starts_with("router: its networks, "), "{unread}");
        let unbound = refused("lan\tprovider\t-\t-\t-\t-\t-\tuntagged\t-\t-\n", run, &[]);
        assert!(
            unbound.starts_with("router: the network lan is bound to no socket"),
            "{unbound}"
        );
        assert_eq!(
            refused(
                "lan\tprovider\t-\t-\t-\t-\t52:54:00:00:41:03\ttagged\t-\t-\n",
                run,
                &[]
            ),
            "lan arrives untagged on gw.efi's wire and tagged on router's, and the test's \
             switch is told no port's mode"
        );
        let unstarted = refused(ROUTER, &run.join("missing"), &[]);
        assert!(
            unstarted.starts_with("starting the switch on lan: "),
            "{unstarted}"
        );
        // A provider the image dials on the wire the router shares.
        let provided = run.join("provider1");
        std::fs::create_dir(&provided).expect("the provider's directory");
        let concentrator = atomos_provider_simulator::Concentrator::start(
            &provided,
            atomos_provider_simulator::Terms {
                account: "home".to_owned(),
                password: SecretBox::new(Box::from(b"its password".as_slice())),
                proof: atomos_provider_simulator::Proof::Pap,
                beyond: true,
            },
        )
        .expect("a provider");
        assert_eq!(
            refused(ROUTER, run, &[(1, concentrator)]),
            "gw.efi: lan is dialed through a provider the test stands in front of, and \
             another machine of the project is on it, which the test does not boot beside a \
             provider yet"
        );
    }
}
