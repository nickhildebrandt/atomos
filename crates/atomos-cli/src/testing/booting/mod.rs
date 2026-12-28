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
use atomos_qemu::reservation::Reservation;
use atomos_secret::SecretBox;
use atomos_test_image::fitting::{
    Aired, Provisioning, StandIns, TestFitting, stands_in_for_setup, takes_updates,
};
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
        // Where the vault opens at boot, the test stands in for atomos Setup,
        // which installs it once (decision 0258 as amended 2026-12-23,
        // D-20261224-0120); where it takes updates, for Setup's definition of atomos's NV indices as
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
                // The kernel holds new USB devices where its image's line
                // says so, never by `atomos test`'s fitting (decision 0310).
                usb: atomos_test_image::fitting::Usb::AsShipped,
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
        let (installed, credential) = (at.join("setup.credential"), at.join("vault.credential"));
        let opened = self
            .shadow
            .map(|shadow| opened(shadow, (&installed, &credential)))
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
        let credentials = credentials(
            at,
            (self.keys.left_out, self.keys.unbroken),
            begun.held.is_some(),
        )?;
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

/// The system credentials the image is handed, each a file in `at` QEMU
/// gives it as SMBIOS's: the attack round asked, `atomos.attacks`, which a
/// run makes of every attack it does not leave out (decision 0152); the ids
/// of the claims `left_out` leaves out, `atomos.left-out`, and of those
/// `unbroken` leaves unbroken, `atomos.unbroken` (measurement 0073), a line
/// each -- where either names any -- which its daemon reads from
/// `/run/credentials/@system` before it asks or breaks anything; and on a
/// boot the main world's record holds, `held`, the round left unasked,
/// `atomos.unasked`: the daemon says it asked nothing, and answers on its
/// line (docs/boot/testd.md).
///
/// # Errors
///
/// Where a credential's file cannot be written.
fn credentials(
    at: &Path,
    (left_out, unbroken): (Option<&str>, Option<&str>),
    held: bool,
) -> Result<Vec<PathBuf>, Error> {
    [
        ("attacks", Some("asked")),
        ("left-out", left_out),
        ("unbroken", unbroken),
        ("unasked", held.then_some("main")),
    ]
    .into_iter()
    .filter_map(|(name, ids)| ids.map(|ids| (name, ids)))
    .map(|(name, ids)| {
        let file = at.join(format!("{name}.credential"));
        std::fs::write(&file, format!("io.systemd.credential:atomos.{name}={ids}"))
            .with_context(|| format!("writing {}", file.display()))
            .map(|()| file)
    })
    .collect()
}

/// The directory in the run's `at` the project's other machines keep their
/// files in -- disks, firmware variables, TPMs, serial and daemons' lines --
/// only this user's, as the run's is: a machine of the project may be called
/// what the image or the prober is, and none of its files is theirs.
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
                // Where its vault opens at boot, with the stand-in for
                // atomos Setup that installs it with the key handed beside
                // it; where it takes updates, with the one that defines
                // atomos's NV indices.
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
            let (installed, credential) = (
                at.join(format!("{}.setup.credential", neighbour.name)),
                at.join(format!("{}.vault.credential", neighbour.name)),
            );
            let files = (installed.as_path(), credential.as_path());
            let vault = match (carried.vault, &neighbour.vault) {
                (Some(way), Some(copy)) => Some(super::handing::vault_handed(way, copy, files)?),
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
                    password: SecretBox::new(Box::from(password.expose_secret())),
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

/// A machine started from its disk by the run's launcher
/// ([`super::Asked::launcher`]): under QEMU in every run of `atomos test`.
pub(super) struct Launching<'a> {
    /// What starts it.
    pub(super) launcher: &'a dyn qemu::Launcher,
    /// The machine.
    pub(super) machine: &'a qemu::Machine<'a>,
}

impl Starts for Launching<'_> {
    type Running = Running;

    fn started(&self, run: &Path) -> Result<Running, Error> {
        self.launcher.started(self.machine, run, run)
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
            (Some(step), Some(prober)) => {
                Some(route.run(step, || standing_on_its_wires(prober.started(run)?))?)
            }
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
                } = {
                    let launched = |machine| Launching {
                        launcher: self.launcher,
                        machine,
                    };
                    let (image, prober) = (launched(image), prober.map(launched));
                    again.ran(
                        route,
                        (self.display, carried.answering()),
                        (&image, prober.as_ref()),
                        at,
                    )?
                };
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

/// `running`, the prober just started, once it says it stands on its wires:
/// at the first boot, the breaking run's and a test's world's alike.
///
/// # Errors
///
/// It said it could ask nothing, or as [`Running::until`].
pub(super) fn standing_on_its_wires<A: Asked>(mut running: A) -> Result<A, Error> {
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
    let after = AfterTheRound::planned(&route, &carried.claims, prober.is_some())?;
    let measuring = measuring::step(&route, measured);
    route.plan();
    let counting = Counting::said(output, answered_by_the_machines(carried, left));

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => Some(route.run(step, || {
            standing_on_its_wires(launcher.started(prober, run, run)?)
        })?),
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

/// The stand-in for atomos Setup a machine is given, of `setup`, and the
/// way its vault opens, `way`: where it is one the test stands in for Setup
/// for -- every way a vault opens at boot ([`stands_in_for_setup`],
/// decision 0258 as amended 2026-12-23, D-20261224-0120).
fn laid_for(
    setup: Option<&[u8]>,
    way: Option<atomos_config::schema::vault::Unlock>,
) -> Option<(&[u8], atomos_config::schema::vault::Unlock)> {
    setup.zip(way.filter(|way| stands_in_for_setup(Some(*way))))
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
/// way `way`, is given, of `setup`: the one that installs its vault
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
mod tests;
