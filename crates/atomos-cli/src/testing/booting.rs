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
use atomos_config::schema::update::FLOOR_CLAIM;
use atomos_output::Output;
use atomos_qemu::machine::{Capture, Card, HardwareAddress};
use atomos_qemu::reservation::Reservation;
use atomos_secret::SecretBox;
use atomos_test_image::fitting::{Aired, Provisioning, StandIns, TestFitting, stands_in_for_setup};
use atomos_test_world::answer::Speaker;

use super::building::{fitted_for_a_test, keeps_what_testd_links};
use super::connections::Windows;
use super::disturbing::{Disturbance, Disturbed, Machines};
use super::handing::{aired, handed, opened};
use super::impairment::Conditions;
use super::network_state::prober_answers;
use super::qemu::{Asked, Running};
use super::record::Listening;
use super::report::Given;
use super::running::lines_of;
use super::telling::{
    Asking, Counting, answer_told, answered_by_the_machines, answers_of, asked_once, last_said,
    operators_step,
};
use super::{
    ANSWERING, ASKED_INSIDE, ASKED_OUTSIDE, Beside, Besides, Boot, Carried, Ends, FLOODS,
    MACHINE_STARTED, Neighbour, PROBER_MEMORY, PROBER_STARTED, PROBING, RELOADS, STANDING, Shadow,
    Wiring, disturbing, measuring, plan, pulling, qemu, report, steps, switch,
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
        // Where the TPM opens the vault, the test stands in for atomos Setup,
        // which seals it once (decision 0258 as amended 2026-12-23); where it
        // takes updates, for Setup's definition of atomos's NV indices as
        // well (decision 0094 as amended 2026-12-26).
        let stand_ins = stand_ins_for(self.setup, shadow.map(|shadow| shadow.way), carried);
        atomos_test_image::tested(
            &carried.image.uki,
            &TestFitting {
                vault: shadow.map(|shadow| shadow.copy.written.as_str()),
                breaking,
                // The long run's: on the virtual clock, its periods short
                // (Q-266).
                short_periods: qemu::Clock::under_test() == qemu::Clock::Virtual,
                aired: &aired,
                ..self.testd.booted(breaking).fitting().stood_in(stand_ins)
            },
        )
        .context("making the image a test boots")
    }

    /// Boot the image -- made for a test, or one that breaks what it claims
    /// once it has answered -- beside the prober and the providers it dials,
    /// their files in `at`, and wait for them as `waited` does, which is
    /// handed the providers with the networks they are in front of, the
    /// conditions of the links of every wired segment the image is on, and
    /// how the machines were started ([`Begun`]): where every machine
    /// started from the image the main world's did, by the main world's
    /// record `main` ([`steps::held_to`]), neither daemon asks a round of
    /// its own, and the boot is held to what held there.
    pub(super) fn booted<T>(
        &self,
        at: &Path,
        (breaking, main): (bool, Option<&steps::Main>),
        waited: impl FnOnce(
            &qemu::Machine<'_>,
            Option<&qemu::Machine<'_>>,
            Alongside<'_>,
            Begun,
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
                stand_ins_for(self.setup, None, carried),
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
        // The memory of every machine of the boot reserved, held until the
        // last of them has stopped.
        let (_reserved, neighbours, started) =
            self.neighbours_started(at, &beside(at)?, &besides)?;
        // Every machine by the image it started from: what says whether
        // they are the main world's, whose record then holds the boot.
        let probers = self.prober.map(|prober| prober.uki.as_slice());
        let begun = begun((uki, probers), started, (main, &carried.claims));
        let mut keys = self.keys;
        keys.provided = (!besides.provided.is_empty()).then_some(besides.provided.as_str());
        keys.besides = Some(&besides);
        // The prober asks no round of its own on a boot that breaks -- the
        // first boot's round answered it -- nor on one the main world's
        // record holds.
        keys.unasked = breaking || begun.held.is_some();
        // On a run that breaks what the image claims, each machine has a line
        // to its daemon, which takes turns on it: the image breaking a claim,
        // the prober asking it (docs/boot/testd.md, "Asked on its line"). And
        // on one that disturbs it, the image is told on its line to answer
        // again, or to reboot.
        let credentials = credentials(at, self.keys.left_out, begun.held.is_some())?;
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
            let alongside: Alongside<'_> = (&dialled, &conditions, member);
            waited(&image, prober.as_ref(), alongside, begun)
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

/// The system credentials the image's daemon is handed, each a file of its
/// own in `at`: the attack round asked, which a run makes of every attack it
/// does not leave out (decision 0152) -- an ordinary start of a test machine
/// makes none --; the claims `left_out`, where there are any, which the
/// daemon reads before it asks anything; and on a boot the main world's
/// record holds, `held`, the round left unasked: the daemon says it asked
/// nothing, and answers on its line (docs/boot/testd.md).
///
/// # Errors
///
/// Where a credential's file cannot be written.
fn credentials(at: &Path, left_out: Option<&str>, held: bool) -> Result<Vec<PathBuf>, Error> {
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
    if let Some(left) = left_out {
        credentials.push(credential("left-out", left)?);
    }
    if held {
        credentials.push(credential("unasked", "main")?);
    }
    Ok(credentials)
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
    /// The memory of every machine a boot of the image starts, in
    /// mebibytes: the project's other machines beside it, the image and,
    /// where one stands beside it, the prober -- each the whole memory it
    /// is given and what its QEMU holds of its own beside it
    /// (`atomos_qemu::reservation::needed`).
    fn planned(&self) -> u64 {
        self.machines()
            .iter()
            .map(|(_, memory, display)| atomos_qemu::reservation::needed(*memory, *display))
            .fold(0, u64::saturating_add)
    }

    /// Every machine a boot of the image starts, by name, with the memory
    /// it is given and the display it shows on: the project's other
    /// machines beside it, the image and, where one stands beside it, the
    /// prober.
    fn machines(&self) -> Vec<(&str, std::num::NonZeroU64, atomos_qemu::machine::Display)> {
        let image = (
            self.display,
            self.memory.unwrap_or(self.carried.memory),
            self.carried.display,
        );
        let prober = self.prober.map(|_| {
            (
                "the prober",
                PROBER_MEMORY,
                atomos_qemu::machine::Display::None,
            )
        });
        self.neighbours
            .iter()
            .map(|neighbour| {
                (
                    neighbour.name.as_str(),
                    neighbour.carried.memory,
                    neighbour.carried.display,
                )
            })
            .chain([Some(image), prober].into_iter().flatten())
            .collect()
    }

    /// The memory of every machine a boot of the image starts
    /// ([`Boot::planned`]), reserved in one request at the broker of its run
    /// that `environment` names, where it names one
    /// (`atomos_qemu::reservation`): granted before the first of them
    /// starts, so that a test holding the memory of some of its machines
    /// never waits for the rest, which the test beside it may hold while it
    /// waits in turn: hold and wait.
    fn reserved(
        &self,
        environment: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Reservation, Error> {
        Reservation::named_by(self.planned(), environment).with_context(|| {
            let named: Vec<String> = self
                .machines()
                .iter()
                .map(|(name, memory, _)| format!("{name} {memory} MiB"))
                .collect();
            format!(
                "reserving the memory of the machines it boots ({}, each with its QEMU's own)",
                named.join(", ")
            )
        })
    }

    /// Each of the project's other machines, started on its cards: as it was
    /// built, its vault opened by its own passphrase, where it opens one --
    /// in `run`, the run's directory its wires and switches are in, its files
    /// in `at`, a directory of their own below it ([`beside`]). They are the
    /// first machines of the boot, so the memory of all of them -- the image
    /// and the prober too -- is reserved before the first of them starts,
    /// where the run admits machines by what they are given
    /// ([`Boot::reserved`]): it waits here until there is room for all of
    /// them, and the reservation is handed back to be held until the last
    /// has stopped.
    /// With each one's name and the digest of the image it started from.
    fn neighbours_started(
        &self,
        run: &Path,
        at: &Path,
        besides: &Besides,
    ) -> Result<(Reservation, Vec<Running>, steps::Beside), Error> {
        let reserved = self.reserved(|variable| std::env::var_os(variable))?;
        let mut running = Vec::with_capacity(self.neighbours.len());
        let mut started = Vec::with_capacity(self.neighbours.len());
        for (neighbour, cards) in self.neighbours.iter().zip(&besides.cards) {
            let carried = &neighbour.carried;
            // As its own test boots it: made for a test, which trusts the
            // world the prober signs and certifies -- a router as it ships
            // refuses every name of that world, and its desk gets none.
            let fitted = if carried.fitted {
                carried.image.uki.clone()
            } else {
                // Where its TPM opens its vault, with the stand-in for
                // atomos Setup that seals the unlock key handed beside it;
                // where it takes updates, with the one that defines atomos's
                // NV indices.
                neighbour.enrolled.signed(&fitted_for_a_test(
                    self.root,
                    (&neighbour.path, &carried.image.uki),
                    self.testd.with(&neighbour.fixtures),
                    stand_ins_for(self.setup, carried.vault, carried),
                )?)?
            };
            started.push((
                neighbour.name.clone(),
                atomos_cryptography::digest::content(&fitted),
            ));
            let (disk, sector) = carried.disk(at, &neighbour.name, (&neighbour.path, &fitted))?;
            let credential = at.join(format!("{}.vault.credential", neighbour.name));
            let vault = match (carried.vault, &neighbour.vault) {
                (Some(way), Some(copy)) => {
                    Some(super::handing::vault_handed(way, copy, &credential)?)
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
                machine
                    .start(run, at)
                    .with_context(|| format!("starting {} beside it", neighbour.name))?,
            );
        }
        // One the test stands in for atomos Setup for starts again once its
        // vault is sealed (decision 0258): each waited for past that start,
        // after which a reboot it asks for ends it, as the image's does.
        Ok((
            reserved,
            super::qemu::past_their_sealing_starts(running)?,
            started,
        ))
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

/// How a boot's machines were started: each by the image it started from,
/// and -- where those are the main world's machines, by its record -- what
/// the boot is held to, its daemons having asked no round of their own.
pub(super) struct Begun {
    pub(super) images: steps::Images,
    pub(super) held: Option<disturbing::Held>,
}

/// How machines started from the UKIs `image` and `prober` -- where there
/// is one -- beside the project's machines `beside` are begun: each by the
/// SHA-256 of what it started from, and held to the main world's record,
/// `main`, of the image's `claims`, where every one is the main world's
/// ([`steps::held_to`]).
fn begun(
    (image, prober): (&[u8], Option<&[u8]>),
    beside: steps::Beside,
    (main, claims): (Option<&steps::Main>, &str),
) -> Begun {
    let images = steps::Images {
        image: atomos_cryptography::digest::content(image),
        prober: prober.map(atomos_cryptography::digest::content),
        beside,
    };
    let held = steps::held_to(main, &images, claims);
    Begun { images, held }
}

/// What a test's world is held to once its machines are ready, and whether
/// they asked no round of their own yet: what the main world's record holds
/// it to, `by_the_record`, where it holds it ([`Begun::held`]) -- its
/// machines asked none as they started --; else what held of the claims
/// derived from the configuration, the image's `claims`, once both had
/// answered every one in the world itself, as the image's daemon said in
/// `image_said` and the prober in `prober_said` ([`disturbing::Held::derived`]).
fn held_in_its_world(
    by_the_record: Option<disturbing::Held>,
    (image_said, prober_said): (&str, &str),
    claims: &str,
) -> (disturbing::Held, bool) {
    match by_the_record {
        Some(held) => (held, true),
        None => (
            disturbing::Held::derived(image_said, prober_said, claims),
            false,
        ),
    }
}

/// The steps of a boot after the first on a route -- the breaking run's, a
/// test of steps' world (decision 0277 §3) -- that start both machines and
/// wait for them: the prober's start where there is one, the image's, and
/// both machines' answers -- or, where neither asks a round of its own,
/// their saying so.
pub(super) struct Again {
    standing: Option<usize>,
    starting: usize,
    answering: usize,
    probing: Option<usize>,
}

/// Both machines of a boot after the first as they run, once each has said
/// its summary, and what each said.
pub(super) struct Started<R> {
    pub(super) running: R,
    pub(super) prober: Option<R>,
    pub(super) image_said: String,
    pub(super) prober_said: String,
}

/// What starts a machine of a boot after the first from its disk, as it
/// runs: QEMU, or a stand-in.
pub(super) trait Starts {
    /// The machine as it runs, asked on its line.
    type Running: Asked;

    /// Started, its files in `run`.
    ///
    /// # Errors
    ///
    /// Where it could not be.
    fn started(&self, run: &Path) -> Result<Self::Running, Error>;
}

/// A machine under QEMU, started from its disk.
impl Starts for qemu::Machine<'_> {
    type Running = Running;

    fn started(&self, run: &Path) -> Result<Running, Error> {
        self.start(run, run)
    }
}

impl Again {
    /// Its steps, added to `route` before the caller's: `display` started
    /// again on its `wires`, beside the prober where there is one,
    /// `probed`.
    pub(super) fn planned(
        route: &atomos_output::Route,
        (display, wires): (&str, usize),
        probed: bool,
    ) -> Self {
        let standing = probed.then(|| route.add_timed(starting_the_prober(wires), PROBER_STARTED));
        let starting = route.add_timed(format!("Start {display} again"), MACHINE_STARTED);
        let answering = route.add_timed("Wait for its answers", ASKED_INSIDE);
        let probing =
            probed.then(|| route.add_timed("Wait for the prober's answers", ASKED_OUTSIDE));
        Self {
            standing,
            starting,
            answering,
            probing,
        }
    }

    /// Its steps run on `route`: the prober started in `run` first, where
    /// there is one, standing on its wires, then `display`'s `image`, and
    /// each waited for until it has said its summary -- the image for as long
    /// as `answering`, what its carried claims give it ([`Carried::answering`]).
    pub(super) fn ran<S: Starts>(
        self,
        route: &atomos_output::Route,
        (display, answering): (&str, std::time::Duration),
        (image, prober): (&S, Option<&S>),
        run: &Path,
    ) -> Result<Started<S::Running>, Error> {
        let mut prober_running = match (self.standing, prober) {
            (Some(step), Some(prober)) => Some(route.run(step, || standing_prober(prober, run))?),
            _ => None,
        };
        let mut running = route.run(self.starting, || image.started(run))?;
        let image_said = route.run(self.answering, || {
            last_said(
                &mut running,
                display,
                "the summary of its answers",
                answering,
                "TESTD ",
                |said| report::summed_up(said, "TESTD "),
            )
        })?;
        let prober_said = match (self.probing, prober_running.as_mut()) {
            (Some(step), Some(prober)) => route.run(step, || {
                last_said(
                    prober,
                    "the prober",
                    "the summary of what it asked",
                    PROBING,
                    "TESTD probed ",
                    |said| report::summed_up(said, "TESTD probed "),
                )
            })?,
            _ => String::new(),
        };
        Ok(Started {
            running,
            prober: prober_running,
            image_said,
            prober_said,
        })
    }
}

/// A test's world (decision 0277 §3), booted as the image's first boot is
/// but for a run that breaks what it claims: both machines started again
/// from their disks. Where every machine started from the image the main
/// world's did, by its record, each is waited for until it says it asked
/// nothing -- the image's daemon on its line, the prober standing on its
/// wires -- and what held of the claims derived from the configuration in
/// the main world is what the steps' acts settle on; else until each has
/// answered every claim, and what held then.
impl super::steps::Boots for Boot<'_> {
    type Planned = Again;

    fn claims(&self) -> &str {
        &self.carried.claims
    }

    fn display(&self) -> &str {
        self.display
    }

    fn unbroken(&self) -> &BTreeMap<String, String> {
        self.unbroken
    }

    fn planned(&self, route: &atomos_output::Route) -> Again {
        Again::planned(
            route,
            (self.display, self.carried.wires.len()),
            self.prober.is_some(),
        )
    }

    fn taken<T>(
        &self,
        at: &Path,
        ((route, again), main): ((&atomos_output::Route, Again), &steps::Main),
        taken: impl FnOnce(&mut super::steps::Booted<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let carried = self.carried;
        self.booted(
            at,
            (false, Some(main)),
            |image, prober, (dialled, links, member), begun| {
                let Started {
                    mut running,
                    prober: mut prober_running,
                    image_said,
                    prober_said,
                } = again.ran(
                    route,
                    (self.display, carried.answering()),
                    (image, prober),
                    at,
                )?;
                let (held, unasked) =
                    held_in_its_world(begun.held, (&image_said, &prober_said), &carried.claims);
                let mut machines = Machines {
                    image: &mut running,
                    cards: image.cards.len(),
                    prober: as_asked(prober_running.as_mut()),
                    dialled,
                    member,
                    failover: super::plan::failover(
                        &carried.networks,
                        &carried.wires,
                        &carried.world,
                    )
                    .map_err(|why| anyhow!("{}: its networks, {why}", self.display))?,
                    links,
                    claims: &carried.claims,
                };
                taken(&mut super::steps::Booted {
                    machines: &mut machines,
                    held,
                    world: carried.world_beside(self.neighbours)?,
                    unasked,
                })
            },
        )
    }
}

/// The prober started, once it says it stands on its wires.
fn standing_prober<S: Starts>(prober: &S, run: &Path) -> Result<S::Running, Error> {
    let mut running = prober.started(run)?;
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

/// The steps of a boot after the prober's round, each on the route where
/// the image carries a claim it asks and a prober asks it: each flood the
/// prober held asked again between two counts of the image's table
/// ([`super::flooding::counted`]), and then each lease's name the prober's
/// client keeps asked of the image once more after it reloaded its
/// resolver ([`super::reloading::checked`]).
struct AfterTheRound {
    /// The claims a flood is asked by, in their order.
    floods: Vec<String>,
    /// The step that counts the table around each flood, where there is one.
    flooding: Option<usize>,
    /// The step that asks each name after the reload, where there is one.
    reloading: Option<usize>,
}

/// The step the floods are asked in.
const FLOODED: &str = "Count its connection table around each flood";

/// The step each lease's name is asked again in, once the machine reloaded
/// its resolver.
const RELOADED: &str = "Ask each lease's name again once it reloaded its resolver";

impl AfterTheRound {
    /// The steps put on `route` for the claims file `claims`, where a
    /// prober is `probed`: a claim of the reload refused there, before any
    /// machine starts, where it is not of its fields.
    fn planned(route: &atomos_output::Route, claims: &str, probed: bool) -> Result<Self, Error> {
        let floods = super::flooding::flooded(claims);
        let names = super::reloading::names_reloaded(claims)?;
        Ok(Self {
            flooding: (probed && !floods.is_empty()).then(|| route.add_timed(FLOODED, FLOODS)),
            reloading: (probed && !names.is_empty()).then(|| route.add_timed(RELOADED, RELOADS)),
            floods,
        })
    }

    /// What the prober said, `prober_said`, and after it what each step
    /// on `route` added -- the prober's lines from then on, as a claim is
    /// answered by its last line --, told on `output` and heard by
    /// `listening` as each step adds it: a claim the prober's round told
    /// is told again where its answer changed, and counted once, as it was
    /// there. Nothing is asked where there is no prober.
    ///
    /// # Errors
    ///
    /// A machine that could not be told, or said nothing in time; a claim
    /// of the reload not of its fields.
    fn ran(
        &self,
        (route, output, listening): (&atomos_output::Route, &Output, Option<Listening<'_>>),
        (image, prober): (&mut dyn Asked, Option<&mut dyn Asked>),
        (claims, prober_said): (&str, String),
    ) -> Result<String, Error> {
        let Some(prober) = prober else {
            return Ok(prober_said);
        };
        let from = prober_said.len();
        let mut telling =
            super::telling::Telling::new(output, |line: &str| answer_told(line, Speaker::Prober))
                .listened(listening);
        let mut said = prober_said;
        if let Some(step) = self.flooding {
            let counted = route.run(step, || {
                super::flooding::counted((&mut *image, prober), &self.floods, &said)
            })?;
            said.push_str(&counted);
            telling.heard(said.get(from..).unwrap_or_default());
        }
        if let Some(step) = self.reloading {
            said = route.run(step, || super::reloading::checked(image, claims, said))?;
            telling.heard(said.get(from..).unwrap_or_default());
        }
        Ok(said)
    }
}

/// `prober`, where it runs, as the steps after the round and the
/// disturbances ask it ([`Asked`]).
fn as_asked(prober: Option<&mut Running>) -> Option<&mut dyn Asked> {
    prober.map(|prober| prober as &mut dyn Asked)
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
    (image, prober): (&qemu::Machine<'_>, Option<&qemu::Machine<'_>>),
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
    let after = AfterTheRound::planned(&route, &carried.claims, prober.is_some())?;
    let measuring = measuring::step(&route, measured);
    route.plan();
    let counting = Counting::said(output, answered_by_the_machines(carried, left));

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => Some(route.run(step, || standing_prober(prober, run))?),
        _ => None,
    };
    let mut running = route.run(starting, || image.start(run, run))?;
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
            let mut telling = prober_answers(output, (&counting, listening));
            last_said(
                prober,
                "the prober",
                "the summary of what it asked",
                PROBING,
                "TESTD probed ",
                |said| {
                    telling.heard(said, &mut running);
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
    let prober_said = after.ran(
        (&route, output, listening),
        (&mut running, as_asked(prober_running.as_mut())),
        (&carried.claims, prober_said),
    )?;
    let disturbed = if disturbs(disturbing, (&image_said, &prober_said)) {
        disturbing::disturbed(
            output,
            display,
            &mut Machines {
                image: &mut running,
                cards: image.cards.len(),
                prober: as_asked(prober_running.as_mut()),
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
    let image_said = image_said + &refusals(&mut running, (carried, &lines_of(left.keys())))?;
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
/// image of `carried` does not make the claim, or the run's own list left
/// it out, which asks it at no time (Q-187): `left`, the ids both machines
/// are handed as `atomos.left-out`, a line each.
///
/// # Errors
///
/// The image makes the claim, the run did not leave it out, and its round
/// of this boot did not answer it: what `AppArmor` refused is unknown. Or
/// the image's line to its daemon cannot be written, or it does not answer
/// within an answer's patience.
pub(super) fn refusals(
    running: &mut dyn Asked,
    (carried, left): (&Carried, &str),
) -> Result<String, Error> {
    let id = atomos_config::expectations::NOTHING_DENIED;
    let made = carried
        .claims
        .lines()
        .any(|line| line.split('\t').next() == Some(id));
    if !made || left.lines().any(|line| line == id) {
        return Ok(String::new());
    }
    let answered = running
        .said()?
        .lines()
        .filter_map(|line| answer_told(line, Speaker::Machine))
        .any(|told| told.id == id);
    if !answered {
        bail!(
            "{id}: the image makes the claim and the run did not leave it out, yet its round \
             did not answer it -- what AppArmor refused in this boot is unknown"
        );
    }
    let line = running.told(&format!("ask {id}"), ANSWERING, &|line| {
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

/// The stand-in for atomos Setup a machine is given, of `setup`: where its
/// vault's way, `way`, is one the test stands in for Setup for -- the
/// TPM's alone ([`stands_in_for_setup`], decision
/// 0258 as amended 2026-12-23).
fn laid_for(
    setup: Option<&[u8]>,
    way: Option<atomos_config::schema::vault::Unlock>,
) -> Option<&[u8]> {
    setup.filter(|_| stands_in_for_setup(way))
}

/// Whether a machine whose claims are `claims` -- a line each, its id
/// first -- takes updates: every such machine, and no other, is held to the
/// minimum version ([`FLOOR_CLAIM`]).
pub(super) fn takes_updates(claims: &str) -> bool {
    claims
        .lines()
        .filter_map(|line| line.split('\t').next())
        .any(|id| id == FLOOR_CLAIM)
}

/// The stand-in for atomos Setup's definition of atomos's NV indices a
/// machine is given, of `setup`: where it takes updates -- its claims,
/// `claims`, say ([`takes_updates`]) -- the program and the count of the
/// day of the version its UKI, `uki`, says in its `.osrel`, which Setup
/// counts the minimum to as it installs it (decision 0094 as amended
/// 2026-12-26). None for a machine that takes none, or whose UKI names no
/// version of a day -- its minimum then said missing at its start.
fn provisioned_for<'a>(
    setup: Option<&'a [u8]>,
    (claims, uki): (&str, &[u8]),
) -> Option<Provisioning<'a>> {
    let setup = setup.filter(|_| takes_updates(claims))?;
    let version = atomos_update::release::Stated::of_uki(uki)?.version?;
    let day = atomos_update::floor::day_of(&version)?;
    Some((setup, atomos_image::floor::count(day.number())))
}

/// The stand-ins for atomos Setup a machine carrying `carried`, its vault's
/// way `way`, is given, of `setup`: the one that seals its vault
/// ([`laid_for`]) and the one that defines atomos's NV indices
/// ([`provisioned_for`]), each where it needs it.
fn stand_ins_for<'a>(
    setup: Option<&'a [u8]>,
    way: Option<atomos_config::schema::vault::Unlock>,
    carried: &Carried,
) -> StandIns<'a> {
    let provisioning = provisioned_for(setup, (&carried.claims, &carried.image.uki));
    (laid_for(setup, way), provisioning)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_qemu::machine::{Card, Network};
    use atomos_secret::SecretBox;
    use atomos_test_world::answer::Speaker;

    use super::super::tests::{wire, wired};
    use super::AfterTheRound;
    use crate::testing::disturbing::tests::Scripted;
    use crate::testing::flooding::{COUNTING, FLOODING};
    use crate::testing::reloading::RELOADING;

    /// A claims file of a flood and of a name kept through a reload.
    const AFTER: &str = "firewall:synproxy/fibre/22\t4\tnetworks.internet:9\tsynproxied\tfibre\t\
                         tcp/22\t7\n\
                         networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\t\
                         names-reloaded\tlan\tatomos-reloaded.lan.office.example.com\t\
                         02:00:00:00:4e:06\n";

    /// What the prober said of its round where it held both.
    const ROUND: &str = "TESTD probed ok firewall:synproxy/fibre/22 [networks.internet:9]\n\
                         TESTD probed ok networks:lease_names_reloaded/lan \
                         [networks.dhcp.range:14]\n\
                         TESTD probed summary 2 answered, 0 failed\n";

    #[test]
    fn after_the_round_the_floods_and_the_reload_are_steps_of_their_own_each_failure_told_as_it_comes()
     {
        // Requirement: CONTRIBUTING §6b, the route first and a failed claim
        // said where it fails -- the floods counted and each lease's name
        // asked again once the machine reloaded its resolver are each a
        // step on the route, and a claim the prober's round told as held
        // is told again, as it failed there, and heard by the run's record.
        // Technique: state transition over a scripted machine and prober,
        // each step failing its claim. Oracle: docs/cli.md, a test's route
        // and its timeline; docs/boot/testd.md, `tracked` and `reloaded`.
        let output = atomos_output::Output::new(false);
        let route = output.route("Test gw");
        let after = AfterTheRound::planned(&route, AFTER, true).expect("planned");
        assert_eq!((after.flooding, after.reloading), (Some(0), Some(1)));
        route.plan();
        let run = tempfile::Builder::new()
            .prefix("atomos-cli-test-")
            .tempdir()
            .expect("a directory of the test's own");
        let subject = crate::testing::record::Subject::new(
            "gw",
            (Path::new("gw.efi"), None, None),
            run.path(),
        );
        let file = run.path().join("events.jsonl");
        let recording = crate::testing::record::Recording::new(
            &[crate::command_line::arguments::Report {
                format: crate::command_line::arguments::ReportFormat::Events,
                file: file.clone(),
            }],
            std::time::SystemTime::now(),
        )
        .expect("begun");
        let kinds = std::collections::BTreeMap::new();
        let listening = Some(crate::testing::record::Listening {
            recording: &recording,
            subject: &subject,
            phase: crate::testing::record::Phase::First,
            kinds: &kinds,
        });
        let mut image = Scripted::saying(&[
            "TESTD tracked 212 167772",
            "TESTD tracked 31000 167772",
            "TESTD reloaded atomos-reloaded.lan.office.example.com\tanswered with nothing",
        ])
        .within(|line| {
            if line == "tracked" {
                COUNTING
            } else {
                RELOADING
            }
        });
        let mut prober =
            Scripted::saying(&["TESTD probed ok firewall:synproxy/fibre/22 [networks.internet:9]"])
                .within(|_| FLOODING);
        let said = after
            .ran(
                (&route, &output, listening),
                (&mut image, Some(&mut prober)),
                (AFTER, ROUND.to_owned()),
            )
            .expect("asked");
        assert_eq!(
            said,
            format!(
                "{ROUND}TESTD probed failed firewall:synproxy/fibre/22 [networks.internet:9]\tthe \
                 flood left 30788 more entries in the connection table, from 212 to 31000, where \
                 the SYN proxy's thresholds keep a flood to 10485, a 16th of its 167772\n\
                 TESTD probed failed networks:lease_names_reloaded/lan [networks.dhcp.range:14]\t\
                 the name is not answered as before once the machine reloaded its resolver: \
                 answered with nothing\n"
            )
        );
        assert_eq!(
            image.done,
            [
                "tracked",
                "tracked",
                "reloaded atomos-reloaded.lan.office.example.com"
            ]
        );
        assert_eq!(prober.done, ["ask firewall:synproxy/fibre/22"]);
        // Each failure told as its step added it, and heard once.
        let stream = std::fs::read_to_string(&file).expect("written");
        assert_eq!(stream.matches("\"event\":\"attempt.finished\"").count(), 2);
    }

    #[test]
    fn no_step_comes_after_the_round_where_no_prober_asks_or_nothing_is_claimed_of_it() {
        // Requirement: a step is on the route only where it asks something
        // -- a prober, and a claim of its kind --, a claims file whose name
        // is short of its fields refused before any machine starts, and a
        // run without a prober asks nothing. Technique: partition -- no
        // prober, no such claim, a claim short of a field. Oracle:
        // docs/cli.md, a test's route.
        let output = atomos_output::Output::new(false);
        let route = output.route("Test gw");
        for (claims, probed) in [(AFTER, false), ("", true)] {
            let after = AfterTheRound::planned(&route, claims, probed).expect("planned");
            assert_eq!((after.flooding, after.reloading), (None, None));
        }
        let short = "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\t\
                     names-reloaded\tlan\t02:00:00:00:4e:06\n";
        let refused = AfterTheRound::planned(&route, short, true)
            .err()
            .expect("refused");
        assert!(
            atomos_error::said(refused.as_ref()).starts_with("a claim of the kind names-reloaded "),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let after = AfterTheRound::planned(&route, AFTER, false).expect("planned");
        let mut image = Scripted::saying(&[]);
        let said = after
            .ran(
                (&route, &output, None),
                (&mut image, None),
                (AFTER, ROUND.to_owned()),
            )
            .expect("nothing asked");
        assert_eq!(said, ROUND);
        assert!(image.done.is_empty(), "{:?}", image.done);
        // A prober, and nothing claimed of it: neither machine is asked.
        let after = AfterTheRound::planned(&route, "", true).expect("planned");
        let mut prober = Scripted::saying(&[]);
        let said = after
            .ran(
                (&route, &output, None),
                (&mut image, Some(&mut prober)),
                ("", ROUND.to_owned()),
            )
            .expect("nothing asked");
        assert_eq!(said, ROUND);
        assert!(image.done.is_empty(), "{:?}", image.done);
        assert!(prober.done.is_empty(), "{:?}", prober.done);
    }

    #[test]
    fn a_running_prober_is_asked_as_any_machine_and_none_is_asked_nothing() {
        // Requirement: the steps after the round and the disturbances ask
        // the prober as they ask any machine ([`super::Asked`]). Technique:
        // partition -- a prober running, none. Oracle: the cast's own type.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut prober = crate::testing::qemu::tests::unaskable(temporary.path());
        assert!(super::as_asked(Some(&mut prober)).is_some());
        assert!(super::as_asked(None).is_none());
    }

    /// Verifies: REQ-TPM-19. Technique: partition. Oracle: specification.
    /// The stand-in for atomos Setup is laid only into a machine whose
    /// vault the TPM opens; none is laid where there is none to lay.
    #[test]
    fn the_stand_in_is_laid_only_where_the_tpm_opens_the_vault() {
        use atomos_config::schema::vault::Unlock;
        let setup = Some(&b"the stand-in"[..]);
        assert_eq!(super::laid_for(setup, Some(Unlock::Tpm)), setup);
        for way in [None, Some(Unlock::Passphrase), Some(Unlock::Hypervisor)] {
            assert_eq!(super::laid_for(setup, way), None);
        }
        assert_eq!(super::laid_for(None, Some(Unlock::Tpm)), None);
    }

    /// Verifies: REQ-TPM-22. Technique: partition -- a machine that takes
    /// updates and one that takes none; a UKI that names a version of a
    /// day, one that names none. Oracle: specification: Setup's definition
    /// of the NV indices is stood in for only where the machine takes
    /// updates, the minimum counted to its version's own day.
    #[test]
    fn setup_s_nv_indices_are_stood_in_for_only_where_the_machine_takes_updates() {
        use atomos_config::schema::vault::Unlock;
        let setup = Some(&b"the stand-in"[..]);
        let updated = "base:hostname\tgw\nupdates:floor\tthe minimum\n";
        let uki = crate::testing::enrolling::tests::an_image_released(
            "ID=atomos\nIMAGE_VERSION=20261226t1200z\n",
            "quiet",
        );
        let day = atomos_update::floor::day_of("20261226t1200z").expect("a day");
        assert_eq!(
            super::provisioned_for(setup, (updated, &uki)),
            Some((
                &b"the stand-in"[..],
                atomos_image::floor::count(day.number())
            ))
        );
        assert_eq!(
            super::provisioned_for(setup, ("base:hostname\tgw\n", &uki)),
            None
        );
        assert_eq!(super::provisioned_for(None, (updated, &uki)), None);
        let unversioned =
            crate::testing::enrolling::tests::an_image_released("ID=atomos\n", "quiet");
        assert_eq!(super::provisioned_for(setup, (updated, &unversioned)), None);
        // Both stand-ins, each where the machine needs it: the seal where its
        // TPM opens its vault, the NV indices where it takes updates.
        let mut carried = wired("", updated, Vec::new());
        carried.image.uki = uki;
        let provisioning = super::provisioned_for(setup, (updated, &carried.image.uki));
        assert!(provisioning.is_some());
        assert_eq!(
            super::stand_ins_for(setup, Some(Unlock::Tpm), &carried),
            (setup, provisioning)
        );
        assert_eq!(
            super::stand_ins_for(setup, None, &carried),
            (None, provisioning)
        );
        carried.claims = String::from("base:hostname\tgw\n");
        assert_eq!(super::stand_ins_for(setup, None, &carried), (None, None));
    }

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
        // test -- and the manual's "How a machine is tested", the
        // project's other machines started as their own tests boot them,
        // with no line to the harness.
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

    /// Requirement decision 0277 §3 with the coordinator's ruling of
    /// 2026-12-26 (a step's world held to the main world's record): each
    /// machine named by the SHA-256 of the UKI it started from, and a boot
    /// held to the record only where every one is the main world's -- the
    /// same bytes, the main world's own boot with no record, and an image of
    /// other bytes. Technique: partition. Oracle: FIPS 180-2's test vector
    /// for "abc", and the record's own lines.
    #[test]
    fn a_boot_is_named_by_its_images_digests_and_held_to_the_record_only_of_the_same() {
        let abc = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let beside = vec![("files".to_owned(), abc)];
        let claims = "dns:asks/lan\t4\tnetworks.role:4\tresolves\tlan\n";
        let main_world = super::begun(
            (b"abc".as_slice(), Some(b"prober".as_slice())),
            beside.clone(),
            (None, claims),
        );
        assert_eq!(main_world.images.image, abc);
        assert_eq!(
            main_world.images.prober,
            Some(atomos_cryptography::digest::content(b"prober"))
        );
        assert_eq!(main_world.images.beside, beside);
        assert!(main_world.held.is_none(), "the main world asks its round");
        let main = super::steps::Main::new(
            main_world.images,
            ("TESTD ok dns:asks/lan [networks.role:4]\n", ""),
        );
        let again = super::begun(
            (b"abc".as_slice(), Some(b"prober".as_slice())),
            beside.clone(),
            (Some(&main), claims),
        );
        assert!(again.held.is_some(), "the main world's machines");
        let other = super::begun(
            (b"abd".as_slice(), Some(b"prober".as_slice())),
            beside,
            (Some(&main), claims),
        );
        assert!(other.held.is_none(), "an image of other bytes");
    }

    /// Requirement decision 0152 (the attack round asked of a test's
    /// machine), Q-187 (the claims left out, handed to the daemon) and
    /// decision 0277 §3 with the coordinator's ruling of 2026-12-26 (a
    /// step's world held to the main world's record leaves its daemon's
    /// round unasked): the attack round always, the claims left out only
    /// where there are any, the round left unasked only on a boot the record
    /// holds, in that order. Technique: decision table over the two
    /// conditions, and a directory nothing can be written in. Oracle:
    /// systemd's credential of SMBIOS type 11,
    /// `io.systemd.credential:<name>=<value>` (smbios-type-11(7)), and
    /// docs/boot/testd.md (`atomos.unasked`, whatever it holds).
    #[test]
    fn the_daemon_is_handed_the_attack_round_and_what_is_left_out_or_unasked_only_where_it_is() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let handed = |left: Option<&str>, held: bool| {
            let files = super::credentials(at, left, held).expect("written");
            assert!(files.iter().all(|file| file.parent() == Some(at)));
            files
                .iter()
                .map(|file| std::fs::read_to_string(file).expect("written"))
                .collect::<Vec<_>>()
        };
        let attacks = "io.systemd.credential:atomos.attacks=asked";
        let left = "io.systemd.credential:atomos.left-out=base:hostname\n";
        let unasked = "io.systemd.credential:atomos.unasked=main";
        assert_eq!(handed(None, false), [attacks]);
        assert_eq!(handed(Some("base:hostname\n"), false), [attacks, left]);
        assert_eq!(handed(None, true), [attacks, unasked]);
        assert_eq!(
            handed(Some("base:hostname\n"), true),
            [attacks, left, unasked]
        );
        let nowhere = at.join("not made");
        let refused = super::credentials(&nowhere, None, true).expect_err("nowhere to write");
        assert!(
            atomos_error::said(refused.as_ref()).starts_with(&format!(
                "writing {}: ",
                nowhere.join("attacks.credential").display()
            )),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    /// Requirement decision 0277 §3, F2 (b), with the coordinator's ruling
    /// of 2026-12-26: a step's world held to the main world's record settles
    /// on what held there, its machines having asked no round of their own
    /// yet; one the record does not hold settles on what held once both
    /// answered in the world itself. Technique: partition -- held by the
    /// record, and not. Oracle: [`super::disturbing::Held::derived`] of the
    /// main world's lines and of the world's own, which differ.
    #[test]
    fn a_world_settles_on_the_record_where_it_holds_it_and_else_on_its_own_answers() {
        use super::disturbing::Held;
        let claims = "dns:asks/lan\t4\tnetworks.role:4\tresolves\tlan\n";
        let there = "TESTD ok dns:asks/lan [networks.role:4]\n";
        let here = "TESTD summary 0 answered, 0 failed\n";
        let recorded = format!("{:?}", Held::derived(there, "", claims));
        let own = format!("{:?}", Held::derived(here, "", claims));
        assert_ne!(recorded, own, "the partitions differ");
        let (held, unasked) =
            super::held_in_its_world(Some(Held::derived(there, "", claims)), (here, ""), claims);
        assert_eq!(format!("{held:?}"), recorded);
        assert!(unasked, "held to the record, they asked none");
        let (held, unasked) = super::held_in_its_world(None, (here, ""), claims);
        assert_eq!(format!("{held:?}"), own);
        assert!(!unasked, "they asked their round in the world");
    }

    /// The claims of the image [`booted_in`] boots.
    const CLAIMED: &str = "dns:asks/lan\t4\tnetworks.role:4\tresolves\tlan\n";

    /// A machine of the image under test, fitted for a test already, built
    /// in `root`'s directory `name` as a build writes it: its UKI there and
    /// what it carries.
    fn fitted_in(root: &Path, name: &str) -> (PathBuf, super::Carried) {
        let at = root.join(name);
        let (uki_of, _) = super::super::tests::an_image_carrying(&at, CLAIMED);
        let path = at.join("image.efi");
        std::fs::write(&path, uki_of("")).expect("written");
        let mut carried = super::super::carried(&path).expect("carried");
        carried.fitted = true;
        (path, carried)
    }

    /// What `boot` handed its machines, booted in `at` as `asked` says --
    /// breaking, and by which record of the main world -- up to the start
    /// of its machines, which `atomos test`'s wait would start: each
    /// credential of the image's by what it holds, the names of what the
    /// prober is handed, and how the machines were begun.
    fn booted_in(
        boot: &super::Boot<'_>,
        at: &Path,
        asked: (bool, Option<&super::steps::Main>),
    ) -> (Vec<String>, Vec<&'static str>, super::Begun) {
        std::fs::create_dir(at).expect("made");
        boot.booted(at, asked, |image, prober, (dialled, _, member), begun| {
            assert!(dialled.is_empty() && member.is_none(), "nothing beside");
            let credentials = image
                .credentials
                .iter()
                .map(|file| std::fs::read_to_string(file).expect("written"))
                .collect();
            let given = prober.map_or_else(Vec::new, |prober| {
                prober.handed.iter().map(|(name, _)| *name).collect()
            });
            Ok((credentials, given, begun))
        })
        .expect("booted")
    }

    /// Requirement decision 0277 §3 with the coordinator's ruling of
    /// 2026-12-26 (a step's world held to the main world's record) and
    /// Q-239 (the breaking run): a boot names its machines by the SHA-256
    /// of the UKIs they start from, and only one whose machines are the
    /// main world's, by its record, is held to it -- the image's daemon
    /// handed the round left unasked, the prober its `unasked`; the main
    /// world's own boot and a world of another image ask in full, and the
    /// breaking boot leaves the prober's round alone unasked. Technique:
    /// state transition over a run's boots -- the main world, a step's
    /// world of the same machines, one of another image, the breaking
    /// boot -- each booted as `atomos test` boots it up to its machines'
    /// start, which the test's wait stands in for. Oracle: the UKIs'
    /// digests computed apart (FIPS 180-4 SHA-256), systemd's credential of
    /// SMBIOS type 11 and docs/boot/testd.md.
    #[test]
    fn a_boot_is_held_to_the_main_world_s_record_only_where_its_machines_are_the_main_world_s() {
        use atomos_cryptography::digest::content;
        let directory = super::super::tests::a_project_s_directory(&["image", "prober"]);
        let root = directory.path();
        let keys = root.join("keys");
        let (path, carried) = fitted_in(root, "image");
        let (_, probers) = fitted_in(root, "prober");
        let prober = super::super::building::Prober {
            system: probers.system.expect("its system beside it"),
            uki: probers.image.uki,
            enrolled: crate::testing::enrolling::enrolled(Some(&keys), "the prober")
                .expect("enrolled"),
        };
        let own = crate::testing::enrolling::enrolled(Some(&keys), "gw").expect("enrolled");
        let recorder = crate::testing::record::Recorder::new(
            None,
            crate::testing::record::Subject::new("gw", (&path, None, None), root),
            "",
        );
        let unbroken = std::collections::BTreeMap::new();
        let boot = super::Boot {
            path: &path,
            display: "gw.efi",
            carried: &carried,
            root,
            testd: super::super::fixtures::Daemon::of(&[], &[]),
            shadow: None,
            setup: None,
            prober: Some(&prober),
            keys: super::Beside::default(),
            enrolled: &own,
            memory: None,
            capture: false,
            neighbours: &[],
            found: super::super::Found::default(),
            unbroken: &unbroken,
            recorder: &recorder,
        };
        let attacks = "io.systemd.credential:atomos.attacks=asked";
        let unasked = "io.systemd.credential:atomos.unasked=main";
        // The main world's: every machine by its image, nothing held.
        let (handed, given, first) = booted_in(&boot, &root.join("main"), (false, None));
        assert_eq!(first.images.image, content(&carried.image.uki));
        assert_eq!(first.images.prober, Some(content(&prober.uki)));
        assert!(first.images.beside.is_empty(), "no machine beside it");
        assert!(first.held.is_none(), "the main world asks its round");
        assert_eq!(handed, [attacks]);
        assert!(!given.contains(&"unasked"), "{given:?}");
        let said = ("TESTD ok dns:asks/lan [networks.role:4]\n", "");
        let main = super::steps::Main::new(first.images.clone(), said);
        // A step's world of the same machines: held, neither daemon asks.
        let (handed, given, world) = booted_in(&boot, &root.join("world"), (false, Some(&main)));
        assert_eq!(world.images, first.images);
        assert!(world.held.is_some(), "held to the main world's record");
        assert_eq!(handed, [attacks, unasked]);
        assert!(given.contains(&"unasked"), "{given:?}");
        // A record of another image: the world asks in full.
        let another = super::steps::Images {
            image: content(b"another image"),
            ..first.images.clone()
        };
        let other = super::steps::Main::new(another, said);
        let (handed, given, elsewhere) =
            booted_in(&boot, &root.join("elsewhere"), (false, Some(&other)));
        assert!(elsewhere.held.is_none(), "not the main world's machines");
        assert_eq!(handed, [attacks]);
        assert!(!given.contains(&"unasked"), "{given:?}");
        // The breaking boot: the prober asks no round of its own, the image's
        // daemon does.
        let (handed, given, broken) = booted_in(&boot, &root.join("broken"), (true, None));
        assert!(broken.held.is_none());
        assert_eq!(handed, [attacks]);
        assert!(given.contains(&"unasked"), "{given:?}");
        // And as a test's world is booted: its claims, its name, what the
        // run leaves unbroken, and its steps -- the prober's among them.
        assert_eq!(super::super::steps::Boots::claims(&boot), CLAIMED);
        assert_eq!(super::super::steps::Boots::display(&boot), "gw.efi");
        assert!(super::super::steps::Boots::unbroken(&boot).is_empty());
        let output = atomos_output::Output::new(false);
        let route = output.route("Take tests:t in a world of its own");
        let again = super::super::steps::Boots::planned(&boot, &route);
        assert!(again.standing.is_some() && again.probing.is_some());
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
            copy: super::super::VaultCopy::new(String::new(), passphrase),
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
            vault: None,
            another: false,
            fixtures: Vec::new(),
            enrolled: enrolled(),
        }];
        let image = wired("", "", Vec::new());
        let unbroken = std::collections::BTreeMap::new();
        let own = enrolled();
        let recorder = crate::testing::record::Recorder::new(
            None,
            crate::testing::record::Subject::new("gw", (&path, None, None), run),
            "",
        );
        let boot = super::Boot {
            path: &path,
            display: "gw.efi",
            carried: &image,
            root: run,
            testd: super::super::fixtures::Daemon::of(&[], &[]),
            shadow: None,
            setup: None,
            prober: None,
            keys: super::Beside::default(),
            enrolled: &own,
            memory: None,
            capture: false,
            neighbours: &neighbours,
            found: super::super::Found::default(),
            unbroken: &unbroken,
            recorder: &recorder,
        };
        let at = super::beside(run).expect("made");
        let besides = super::Besides {
            cards: vec![Vec::new()],
            ..super::Besides::default()
        };
        let refused = boot
            .neighbours_started(run, &at, &besides)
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

    /// A broker of the host's memory at `socket` that answers the first
    /// request `answer` and keeps the connection until its other side
    /// closes it; it says the request it read.
    fn a_broker(socket: &Path, answer: &'static [u8]) -> std::thread::JoinHandle<String> {
        use std::io::{BufRead as _, Read as _, Write as _};
        let listener = std::os::unix::net::UnixListener::bind(socket).expect("a socket");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("asked");
            let mut reader = std::io::BufReader::new(&stream);
            let mut request = String::new();
            reader.read_line(&mut request).expect("a request");
            (&stream).write_all(answer).expect("answered");
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).expect("held until its end");
            request
        })
    }

    /// Verifies: REQ-CI-641. Technique: partition over the machines a boot
    /// starts. Oracle: specification: `atomos test` reserves the memory of
    /// every machine of a boot in one request before the first starts,
    /// under the account its run names.
    #[test]
    fn a_boot_reserves_the_memory_of_all_its_machines_in_one_request() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let (uki_of, _) = super::super::tests::an_image_carrying(run, "storage:imported/data\n");
        let path = run.join("image.efi");
        std::fs::write(&path, uki_of("")).expect("written");
        let mut neighbour = super::super::carried(&path).expect("carried");
        neighbour.memory = atomos_qemu::machine::mebibytes(2048);
        let keys = tempfile::tempdir().expect("a keys directory");
        crate::testing::enrolling::tests::a_db_key(keys.path());
        let enrolled =
            || super::super::enrolling::enrolled(Some(keys.path()), "keeper").expect("enrolled");
        let neighbours = [super::super::Neighbour {
            name: "keeper".to_owned(),
            carried: neighbour,
            path: path.clone(),
            vault: None,
            another: false,
            fixtures: Vec::new(),
            enrolled: enrolled(),
        }];
        let mut image = wired("", "", Vec::new());
        image.memory = atomos_qemu::machine::mebibytes(4096);
        let unbroken = std::collections::BTreeMap::new();
        let own = enrolled();
        let recorder = crate::testing::record::Recorder::new(
            None,
            crate::testing::record::Subject::new("gw", (&path, None, None), run),
            "",
        );
        let alone = super::Boot {
            path: &path,
            display: "gw.efi",
            carried: &image,
            root: run,
            testd: super::super::fixtures::Daemon::of(&[], &[]),
            shadow: None,
            setup: None,
            prober: None,
            keys: super::Beside::default(),
            enrolled: &own,
            memory: None,
            capture: false,
            neighbours: &[],
            found: super::super::Found::default(),
            unbroken: &unbroken,
            recorder: &recorder,
        };
        // The image alone, as it carries its memory, and its QEMU's own.
        let needed = atomos_qemu::reservation::needed;
        let none = atomos_qemu::machine::Display::None;
        assert_eq!(image.display, none);
        assert_eq!(alone.planned(), needed(image.memory, none));
        // Beside the prober and a neighbour, the image's memory as the run
        // asks it: all three together.
        let built = tempfile::tempdir().expect("the prober's directory");
        let prober = crate::testing::building::tests::a_prober(built.path());
        let beside = super::Boot {
            prober: Some(&prober),
            memory: Some(atomos_qemu::machine::mebibytes(8192)),
            neighbours: &neighbours,
            ..alone
        };
        assert_eq!(neighbours[0].carried.display, none);
        let all = 2048 + 8192 + 1536 + 3 * atomos_qemu::reservation::OWN;
        assert_eq!(beside.planned(), all);
        // Asked of the run's broker once, under its account, and held until
        // the reservation is dropped.
        let environment = |broker: &'static str| {
            let socket = run.join(broker);
            move |name: &str| match name {
                atomos_qemu::reservation::BROKER => Some(socket.clone().into_os_string()),
                atomos_qemu::reservation::ACCOUNT => Some(std::ffi::OsString::from("5")),
                _ => None,
            }
        };
        let granting = a_broker(&run.join("granting"), b"granted\n");
        let reserved = beside.reserved(environment("granting")).expect("granted");
        assert!(reserved.held());
        drop(reserved);
        assert_eq!(
            granting.join().expect("it ran"),
            format!("reserve 5 {all}\n")
        );
        // A refusal ends the boot before any machine starts, naming each
        // machine and saying why.
        let refusing = a_broker(&run.join("refusing"), b"refused nothing will free\n");
        let refused = beside
            .reserved(environment("refusing"))
            .expect_err("refused");
        assert_eq!(
            refusing.join().expect("it ran"),
            format!("reserve 5 {all}\n")
        );
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "reserving the memory of the machines it boots (keeper 2048 MiB, gw.efi 8192 MiB, \
                 the prober 1536 MiB, each with its QEMU's own): the broker of the host's memory \
                 refused {all} MiB: nothing will free"
            )
        );
    }

    /// What starts a stand-in machine: one that has said `said` as it came
    /// up, each start remembered by the directory it was given.
    struct Saying {
        said: &'static str,
        started: std::cell::RefCell<Vec<PathBuf>>,
    }

    impl Saying {
        fn new(said: &'static str) -> Self {
            Self {
                said,
                started: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl super::Starts for Saying {
        type Running = crate::testing::disturbing::tests::Scripted;

        fn started(&self, run: &Path) -> Result<Self::Running, anyhow::Error> {
            self.started.borrow_mut().push(run.to_owned());
            Ok(crate::testing::disturbing::tests::Scripted::having_said(
                self.said,
            ))
        }
    }

    /// Requirement decision 0277 §3 and Q-239 (a boot after the first, a
    /// test's world's or the breaking run's): state transition -- the
    /// prober started first and standing on its wires, then the image, each
    /// waited for until it said its summary; a prober that could stand on
    /// nothing, and an image of no prober. Oracle: the daemons' lines
    /// (docs/boot/testd.md).
    #[test]
    fn a_boot_after_the_first_starts_the_prober_then_the_image_and_waits_for_each_summary() {
        let output = atomos_output::Output::new(false);
        let run = Path::new("/run/steps/t");
        let image = Saying::new("TESTD ok a:one [a:1]\nTESTD summary 1 answered, 0 failed\n");
        let prober = Saying::new(
            "TESTD probing on 1 wire\nTESTD probed ok b:two [b:2]\nTESTD probed summary 1 \
             answered, 0 failed\n",
        );
        let route = output.route("Take tests:t in a world of its own");
        let again = super::Again::planned(&route, ("gw", 1), true);
        route.plan();
        let started = again
            .ran(
                &route,
                ("gw", super::super::ANSWERING),
                (&image, Some(&prober)),
                run,
            )
            .expect("both answered");
        assert_eq!(started.image_said, image.said);
        assert_eq!(started.prober_said, prober.said);
        assert!(started.prober.is_some());
        assert_eq!(*image.started.borrow(), [run]);
        assert_eq!(*prober.started.borrow(), [run]);
        // A prober that could stand on nothing ends the boot, saying why.
        let lost = Saying::new("TESTD probed nothing\tno wire\n");
        let route = output.route("Take tests:t in a world of its own");
        let again = super::Again::planned(&route, ("gw", 1), true);
        route.plan();
        let Err(refused) = again.ran(
            &route,
            ("gw", super::super::ANSWERING),
            (&image, Some(&lost)),
            run,
        ) else {
            panic!("the prober stood on nothing");
        };
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "the prober could ask nothing: no wire"
        );
        // An image of no prober: its own answers alone.
        let route = output.route("Take tests:t in a world of its own");
        let again = super::Again::planned(&route, ("gw", 0), false);
        route.plan();
        let started = again
            .ran(&route, ("gw", super::super::ANSWERING), (&image, None), run)
            .expect("answered");
        assert!(started.prober.is_none());
        assert_eq!(started.prober_said, "");
    }
}
