// SPDX-License-Identifier: Apache-2.0

//! A boot of the image beside the prober: the wires between them and the
//! project's other machines, the providers in front of the networks it dials,
//! and both machines started and asked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use atomos_config::schema::vault::Unlock;
use atomos_image::read::Format;
use atomos_output::Output;
use secrecy::{ExposeSecret as _, SecretBox};

use super::building::Starting::Itself;
use super::building::{around, fitted_for_a_test};
use super::disturbing::{Disturbance, Disturbed, Machines};
use super::handing::{aired, handed, opened};
use super::report::Answer;
use super::telling::{
    Counting, Telling, answer_told, answered_by_the_machines, asked_once, last_said, operators_step,
};
use super::{
    ANSWERING, Beside, Besides, Boot, Carried, PROBER_DISK_SLOT, PROBER_MEMORY, PROBING, STANDING,
    Shadow, Wiring, disturbing, plan, qemu, qemu_format, report, stand_in, switch,
};

/// What of the neighbours' worlds, `theirs`, the world the prober stands
/// for answers beside the image's own, `own`: their resolvers, clocks and
/// pages, and the router a fixed public address leaves through, where the
/// world stands on it (Q-275) -- a line each, none twice and none the
/// image's world has -- and the names of their clocks and their pages'
/// hosts, which the world's certificate is for.
fn beside_worlds<'a>(own: &str, theirs: impl Iterator<Item = &'a str>) -> (String, Vec<String>) {
    use std::fmt::Write as _;
    let (mut world, mut certified) = (String::new(), Vec::new());
    for line in theirs.flat_map(str::lines).filter(|line| {
        ["resolver\t", "clock\t", "page\t", "gateway\t"]
            .iter()
            .any(|kind| line.starts_with(kind))
            && !own.lines().any(|owned| owned == *line)
    }) {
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
fn way_out<'a>(networks: &'a str, network: &str) -> Option<&'a str> {
    networks.lines().find(|line| {
        let fields: Vec<&str> = line.split('\t').collect();
        matches!(
            fields[..],
            [name, "consumer", address, _, "exposed" | "outbound", ..]
                if name == network && address != "pppoe"
        )
    })
}

/// Whether the networks a machine's image carries say it runs `network`.
pub(super) fn runs(networks: &str, network: &str) -> bool {
    networks.lines().any(|line| {
        let mut fields = line.split('\t');
        fields.next() == Some(network) && fields.next() == Some("provider")
    })
}

impl Boot<'_> {
    /// The project's other machines beside the image, on the segments they
    /// share with it -- each a switch, every card on one -- and on theirs.
    fn beside_it(
        &self,
        at: &Path,
        providers: &[(usize, atomos_pppoe::Concentrator)],
    ) -> Result<Besides> {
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
        let mut cards: Vec<Vec<Option<qemu::Card>>> = all[1..]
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
            let world = image.is_none().then(|| self.way_out_on(segment)).flatten();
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
            let switch = switch::Switch::start(at, &segment.name, prober + usize::from(stood_on))
                .with_context(|| format!("starting the switch on {}", segment.name))?;
            if let Some(line) = world {
                let _ = writeln!(besides.world_networks, "{line}");
                let _ = writeln!(
                    besides.world_wires,
                    "{}\t{}\tuntagged",
                    segment.name, segment.prober
                );
                besides.world_cards.push(qemu::Card {
                    address: segment.prober.clone(),
                    slot: None,
                    network: switch.netdev(prober).to_owned(),
                    dump: None,
                });
            }
            for (port, (machine, wire)) in segment.ports.iter().enumerate() {
                if *machine == 0 {
                    besides.overrides.insert(
                        *wire,
                        (
                            switch.netdev(port).to_owned(),
                            switch.netdev(prober).to_owned(),
                        ),
                    );
                    continue;
                }
                let on = &all[*machine].1[*wire];
                cards[machine - 1][*wire] = Some(qemu::Card {
                    address: on.card.clone(),
                    slot: match on.placed {
                        plan::Placed::Slot(slot) => Some(slot),
                        plan::Placed::Anywhere => None,
                    },
                    network: switch.netdev(port).to_owned(),
                    dump: None,
                });
            }
            besides.switches.push(switch);
        }
        besides.cards = cards
            .into_iter()
            .map(|cards| cards.into_iter().flatten().collect())
            .collect();
        besides.provided = self.provided(&all);
        besides.wires = all.into_iter().skip(1).map(|(_, wires)| wires).collect();
        (besides.world, besides.certified) = self.worlds();
        Ok(besides)
    }

    /// A neighbour's way out on `segment`, which the image is not on: where
    /// the prober stands as the world behind it, the neighbour's line of it.
    fn way_out_on(&self, segment: &plan::Segment) -> Option<&str> {
        segment.ports.iter().find_map(|(machine, _)| {
            way_out(
                &self.neighbours[machine - 1].carried.networks,
                &segment.name,
            )
        })
    }

    /// The networks the image joins that a neighbour runs, each with the
    /// image's name -- or, for a class's device, whose name it makes at boot,
    /// its card on the wire, and another device's of its class beside it --
    /// as the prober is handed them. `all` is every machine's wires, the
    /// image's first and the neighbours' in their order.
    fn provided(&self, all: &[(&str, Vec<plan::Wire>)]) -> String {
        use std::fmt::Write as _;
        let named = self.found.named.unwrap_or(self.display);
        let another = self
            .neighbours
            .iter()
            .position(|neighbour| neighbour.another)
            .and_then(|index| all.get(index + 1));
        let mut provided = String::new();
        for wire in &self.carried.wires {
            let found_by = if self.found.class { &wire.card } else { named };
            for (network, _) in &wire.carries {
                if !self
                    .neighbours
                    .iter()
                    .any(|neighbour| runs(&neighbour.carried.networks, network))
                {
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
        provided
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
    fn made(&self, shadow: Option<&Shadow>, breaking: bool) -> Result<Vec<u8>> {
        let carried = self.carried;
        let passphrases = aired(carried, shadow)?;
        let aired: Vec<atomos_engine::deliver::Aired<'_>> = carried
            .radios
            .iter()
            .zip(&passphrases)
            .map(|(aerial, passphrase)| atomos_engine::deliver::Aired {
                network: &aerial.radio.network,
                port: Some(&aerial.port),
                ssid: &aerial.radio.ssid,
                passphrase: passphrase.expose_secret(),
                wire: &aerial.wire,
            })
            .collect();
        atomos_engine::deliver::tested(
            &carried.image.uki,
            self.testd,
            atomos_engine::deliver::TestParts {
                shadow: shadow.map(|shadow| shadow.written.as_str()),
                breaking,
                // The long run's: on the virtual clock, its periods short
                // (Q-266).
                short: qemu::Clock::under_test() == qemu::Clock::Virtual,
                aired: &aired,
            },
        )
        .context("making the image a test boots")
    }

    /// Boot the image -- made for a test, or one that breaks what it claims
    /// once it has answered -- beside the prober and the providers it dials,
    /// their files in `at`, and wait for them as `waited` does, which is
    /// handed the providers with the networks they are in front of.
    pub(super) fn booted<T>(
        &self,
        at: &Path,
        breaking: bool,
        waited: impl FnOnce(
            &qemu::Machine<'_>,
            Option<&qemu::Machine<'_>>,
            &[(&str, &atomos_pppoe::Concentrator)],
        ) -> Result<T>,
    ) -> Result<T> {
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
                &carried.image.uki,
                self.testd,
            )?),
            (false, shadow, breaking) => Some(self.made(shadow, breaking)?),
        }
        .map(|uki| self.enrolled.signed(uki))
        .transpose()?;
        // The test image's UKI, wrapped in a disk of its own -- and, for an
        // image that is a disk, that disk beside it, with its pools.
        // Its members listed beside it (Q-370).
        let (disk, started_from) = match (carried.image.format, &fitted) {
            (Format::Uki, Some(uki)) => (carried.around(at, "image", uki)?, None),
            (Format::Uki, None) => (carried.around(at, "image", &carried.image.uki)?, None),
            (_, Some(uki)) => (self.path.into(), Some(carried.around(at, "image", uki)?)),
            (_, None) => (self.path.into(), None),
        };
        // And the prober the same way: its disk, beside the one around its
        // test image's UKI.
        let prober = self
            .prober
            .map(|(disk, fitted)| {
                let signed = self.enrolled.signed(fitted.clone())?;
                anyhow::Ok((disk, around(at, "prober", &signed, (&[], Itself))?))
            })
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
        // the networks they run are there when it comes up.
        let besides = self.beside_it(at, &providers)?;
        let mut keys = self.keys;
        keys.provided = (!besides.provided.is_empty()).then_some(besides.provided.as_str());
        keys.besides = Some(&besides);
        keys.unasked = breaking;
        let neighbours = self.neighbours_started(at, &besides)?;
        // On a run that breaks what the image claims, each machine has a line
        // to its daemon, which takes turns on it: the image breaking a claim,
        // the prober asking it (docs/boot/testd.md, "Asked on its line"). And
        // on one that disturbs it, the image is told on its line to answer
        // again, or to reboot.
        // The claims left out, as a system credential of the image's, which
        // its daemon reads before it asks anything.
        let credentials = self
            .keys
            .left_out
            .map(|left| {
                let file = at.join("left-out.credential");
                std::fs::write(
                    &file,
                    format!("io.systemd.credential:atomos.left-out={left}"),
                )
                .with_context(|| format!("writing {}", file.display()))
                .map(|()| vec![file])
            })
            .transpose()?
            .unwrap_or_default();
        let (mut image, prober) = machines(
            carried,
            (at, self.enrolled.firmware()),
            (&disk, started_from.as_deref(), opened, credentials),
            prober.as_ref().map(|(disk, started_from)| {
                (
                    disk.as_path(),
                    started_from.as_path(),
                    carried.claims.as_str(),
                    keys,
                )
            }),
            (
                Wiring {
                    providers: &providers,
                    overrides: &besides.overrides,
                    beyond: &besides.world_cards,
                },
                self.memory,
                breaking || !self.disturbing.is_empty(),
                self.capture && !breaking,
            ),
        )
        .map_err(|why| anyhow!("{}: {why}", self.display))?;
        image.stood_in = stand_in::made(at, &carried.mounts, &carried.members)
            .with_context(|| format!("{}: the disks of its mounts and pools", self.display))?;
        let dialled: Vec<(&str, &atomos_pppoe::Concentrator)> = carried
            .providers
            .iter()
            .zip(&providers)
            .map(|(provider, (_, concentrator))| (provider.network.as_str(), concentrator))
            .collect();
        let waited = waited(&image, prober.as_ref(), &dialled);
        // The neighbours down, and the switches between them with them.
        drop(neighbours);
        drop(besides);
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

impl Boot<'_> {
    /// Each of the project's other machines, started on its cards: as it was
    /// built, its vault opened by its own passphrase, where it opens one.
    fn neighbours_started(&self, at: &Path, besides: &Besides) -> Result<Vec<qemu::Running>> {
        let mut running = Vec::with_capacity(self.neighbours.len());
        for ((neighbour, wires), cards) in self
            .neighbours
            .iter()
            .zip(&besides.wires)
            .zip(&besides.cards)
        {
            let carried = &neighbour.carried;
            // As its own test boots it: made for a test, which trusts the
            // world the prober signs and certifies -- a router as it ships
            // refuses every name of that world, and its desk gets none.
            let fitted = if carried.fitted {
                carried.image.uki.clone()
            } else {
                neighbour.enrolled.signed(fitted_for_a_test(
                    self.root,
                    &carried.image.uki,
                    self.testd,
                )?)?
            };
            let disk_slot = plan::disk_slot(wires).map_err(|why| anyhow!(why))?;
            let (disk, started_from) = match carried.image.format {
                Format::Uki => (carried.around(at, &neighbour.name, &fitted)?, None),
                _ => (
                    neighbour.path.clone(),
                    Some((
                        carried.around(at, &neighbour.name, &fitted)?,
                        plan::start_slot(wires, disk_slot).map_err(|why| anyhow!(why))?,
                    )),
                ),
            };
            let credential = at.join(format!("{}.vault.credential", neighbour.name));
            let vault = match (carried.vault, &neighbour.passphrase) {
                (Some(Unlock::Hypervisor), Some(passphrase)) => {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&credential)
                        .with_context(|| format!("creating {}", credential.display()))?;
                    std::io::Write::write_all(
                        &mut file,
                        format!(
                            "io.systemd.credential:atomos.vault={}",
                            passphrase.expose_secret()
                        )
                        .as_bytes(),
                    )
                    .with_context(|| format!("writing {}", credential.display()))?;
                    Some(qemu::Opened::Credential(&credential))
                }
                (Some(_), Some(passphrase)) => Some(qemu::Opened::Typed(passphrase)),
                (Some(_), None) => bail!(
                    "{} opens its vault at boot, and nothing beside it has its passphrase",
                    neighbour.name
                ),
                (None, _) => None,
            };
            let machine = qemu::Machine {
                name: &neighbour.name,
                disk: &disk,
                format: qemu_format(carried.image.format),
                disk_slot,
                memory: carried.memory,
                clock: qemu::Clock::under_test(),
                firmware: neighbour.enrolled.firmware(),
                cards: cards.clone(),
                handed: Vec::new(),
                started_from: started_from
                    .as_ref()
                    .map(|(disk, slot)| qemu::Start { disk, slot: *slot }),
                vault,
                credentials: Vec::new(),
                stood_in: Vec::new(),
                asked: None,
            };
            running.push(
                machine
                    .start(at)
                    .with_context(|| format!("starting {} beside it", neighbour.name))?,
            );
        }
        Ok(running)
    }
}

/// The providers the image dials, each in front of its network's wire: the
/// account its world names let in with the password the vault holds for it,
/// and the prober beyond it. With the wire each stands on, by its index.
fn providers(
    carried: &Carried,
    shadow: Option<&Shadow>,
    run: &Path,
) -> Result<Vec<(usize, atomos_pppoe::Concentrator)>> {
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
            let concentrator = atomos_pppoe::Concentrator::start(
                &at,
                atomos_pppoe::Terms {
                    account: provider.account.clone(),
                    password: SecretBox::new(Box::from(password.expose_secret().as_slice())),
                    proof: atomos_pppoe::Proof::EapMd5,
                    beyond: true,
                },
            )
            .with_context(|| format!("standing a provider in front of {network}"))?;
            Ok((wire, concentrator))
        })
        .collect()
}

/// The prober's cards: one on each of the image's wires -- on the world's
/// side of a provider that stands on it, or what overrides it -- and those
/// beyond them.
fn probers_cards(
    carried: &Carried,
    Wiring {
        providers,
        overrides,
        beyond,
    }: &Wiring<'_>,
    wire: &dyn Fn(usize) -> PathBuf,
) -> Vec<qemu::Card> {
    carried
        .wires
        .iter()
        .enumerate()
        .map(|(index, on)| qemu::Card {
            address: on.prober.clone(),
            slot: None,
            network: overrides.get(&index).map_or_else(
                || {
                    providers
                        .iter()
                        .find(|(at, _)| *at == index)
                        .and_then(|(_, provider)| provider.beyond_netdev())
                        .map_or_else(|| qemu::wire(&wire(index), true), str::to_owned)
                },
                |(_, theirs)| theirs.clone(),
            ),
            dump: None,
        })
        .chain(beyond.iter().cloned())
        .collect()
}

/// The image under test, booted from `disk` with a card on each wire, and
/// the prober booted from its own, with a card on the other end of each and
/// the image's claims, networks, world and wires handed to it -- each
/// started from the disk beside its own, where it has one; the image handed
/// what opens its vault, where it opens one. Both start in `firmware`, their
/// files in `run`.
fn machines<'a>(
    carried: &'a Carried,
    (run, firmware): (&Path, &'a qemu::Firmware),
    (disk, started_from, vault, credentials): (
        &'a Path,
        Option<&'a Path>,
        Option<qemu::Opened<'a>>,
        Vec<PathBuf>,
    ),
    prober: Option<(&'a Path, &'a Path, &str, Beside<'_>)>,
    (
        Wiring {
            providers,
            overrides,
            beyond,
        },
        memory,
        asked,
        capture,
    ): (Wiring<'_>, Option<u64>, bool, bool),
) -> Result<(qemu::Machine<'a>, Option<qemu::Machine<'a>>)> {
    let wire = |index: usize| run.join(format!("wire{index}.sock"));
    // A wire a provider stands on is two: the image's card on the provider's,
    // the prober's on the world's side of it.
    let provider = |index: usize| {
        providers
            .iter()
            .find(|(on, _)| *on == index)
            .map(|(_, provider)| provider)
    };
    let disk_slot = plan::disk_slot(&carried.wires).map_err(|why| anyhow!(why))?;
    let started_from = started_from
        .map(|disk| {
            plan::start_slot(&carried.wires, disk_slot)
                .map(|slot| qemu::Start { disk, slot })
                .map_err(|why| anyhow!(why))
        })
        .transpose()?;
    let image = qemu::Machine {
        name: "image",
        disk,
        format: qemu_format(carried.image.format),
        disk_slot,
        memory: memory.unwrap_or(carried.memory),
        clock: qemu::Clock::under_test(),
        firmware,
        cards: carried
            .wires
            .iter()
            .enumerate()
            .map(|(index, on)| qemu::Card {
                address: on.card.clone(),
                slot: match on.placed {
                    plan::Placed::Slot(slot) => Some(slot),
                    plan::Placed::Anywhere => None,
                },
                // A switch's port where another machine shares the wire.
                network: overrides.get(&index).map_or_else(
                    || {
                        provider(index).map_or_else(
                            || qemu::wire(&wire(index), false),
                            |provider| provider.netdev().to_owned(),
                        )
                    },
                    |(ours, _)| ours.clone(),
                ),
                dump: capture.then(|| run.join(format!("card{index}.pcap"))),
            })
            .collect(),
        handed: Vec::new(),
        started_from,
        vault,
        credentials,
        stood_in: Vec::new(),
        asked: asked
            .then(|| {
                let disks = [Some(disk_slot), started_from.map(|start| start.slot)];
                plan::asked_slot(
                    &carried.wires,
                    &disks.into_iter().flatten().collect::<Vec<_>>(),
                )
            })
            .transpose()
            .map_err(|why| anyhow!(why))?,
    };
    let prober = match prober {
        Some((disk, started_from, asking, keys)) => Some(qemu::Machine {
            name: "prober",
            disk,
            format: "qcow2",
            disk_slot: PROBER_DISK_SLOT,
            memory: PROBER_MEMORY,
            clock: qemu::Clock::Real,
            firmware,
            cards: probers_cards(
                carried,
                &Wiring {
                    providers,
                    overrides,
                    beyond,
                },
                &wire,
            ),
            handed: handed(run, carried, asking, keys)?,
            started_from: Some(qemu::Start {
                disk: started_from,
                slot: plan::start_slot(&[], PROBER_DISK_SLOT).map_err(|why| anyhow!(why))?,
            }),
            vault: None,
            credentials: Vec::new(),
            // Always: the operator's tests are asked on it once the image
            // has answered (Q-186), and every claim it asks while the image
            // breaks it.
            stood_in: Vec::new(),
            asked: Some(
                plan::start_slot(&[], PROBER_DISK_SLOT)
                    .and_then(|start| plan::asked_slot(&[], &[PROBER_DISK_SLOT, start]))
                    .map_err(|why| anyhow!(why))?,
            ),
        }),
        None => None,
    };
    Ok((image, prober))
}

/// Start both machines, the prober first so that it is on every wire when
/// the image comes up, and wait for what each says: the image's answers,
/// where a daemon in it gives them, and the prober's.
pub(super) fn asked_by_both(
    output: &Output,
    (display, disturbing, left): (&str, &[Disturbance], &BTreeMap<String, String>),
    carried: &Carried,
    run: &Path,
    (image, prober): (&qemu::Machine<'_>, Option<&qemu::Machine<'_>>),
    dialled: &[(&str, &atomos_pppoe::Concentrator)],
) -> Result<(String, String, Vec<Disturbed>)> {
    let route = output.route(format!("Test {display}"));
    let standing = prober.map(|_| {
        route.add(format!(
            "Start the prober on {} wire{}",
            carried.wires.len(),
            if carried.wires.len() == 1 { "" } else { "s" }
        ))
    });
    let starting = route.add(format!("Start {display}"));
    let answering = route.add("Wait for its answers to what is asked from inside");
    let probing = prober.map(|_| route.add("Wait for the prober's answers from every network"));
    let testing = operators_step(&route, carried, prober);
    route.plan();
    let counting = Counting::said(output, answered_by_the_machines(carried, left));

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => Some(route.run(step, || {
            let mut running = prober.start(run)?;
            last_said(
                &mut running,
                "the prober",
                "standing on its wires",
                STANDING,
                "TESTD probed ",
                |said| said.contains("TESTD probing"),
            )?;
            Ok::<_, anyhow::Error>(running)
        })?),
        _ => None,
    };
    let mut running = route.run(starting, || image.start(run))?;
    let image_said = route.run(answering, || {
        let mut telling =
            Telling::new(output, |line: &str| answer_told(line, "TESTD ")).counted(&counting);
        last_said(
            &mut running,
            display,
            "the summary of its answers",
            ANSWERING,
            "TESTD ",
            |said| {
                telling.heard(said);
                report::summed_up(said, "TESTD ")
            },
        )
    })?;
    let prober_said = match (probing, prober_running.as_mut()) {
        (Some(step), Some(prober)) => route.run(step, || {
            let mut telling = Telling::new(output, |line: &str| answer_told(line, "TESTD probed "))
                .counted(&counting);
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
                asked_once(output, prober, &image_said, Some(&counting))
            })?;
            prober_said + &asked
        }
        _ => prober_said,
    };
    // Disturbed once every claim held (Q-187): a machine whose claims did not
    // all hold fails as it is, and disturbing it would say nothing more.
    let failed = |said: &str, prefix: &str| {
        said.lines()
            .filter_map(|line| report::answered(line, prefix))
            .any(|claim| matches!(claim.answer, Answer::Failed(_)))
    };
    let disturbed = if disturbing.is_empty()
        || failed(&image_said, "TESTD ")
        || failed(&prober_said, "TESTD probed ")
    {
        Vec::new()
    } else {
        let mut held = report::held(&image_said, "TESTD ");
        held.extend(report::held(&prober_said, "TESTD probed "));
        disturbing::disturbed(
            output,
            display,
            &mut Machines {
                image: &mut running,
                cards: image.cards.len(),
                prober: prober_running.as_mut(),
                dialled,
                failover: super::plan::failover(&carried.networks, &carried.wires, &carried.world),
            },
            &held,
            disturbing,
        )?
    };
    Ok((image_said, prober_said, disturbed))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use super::super::tests::{wire, wired};

    #[test]
    fn the_prober_has_a_card_on_each_of_the_image_s_wires_and_beyond_them() {
        // On each wire, the prober's card at the address the wire names: on
        // the wire's own socket, listening -- or, where another machine
        // shares the wire, the switch's port its override names -- and
        // after them the cards beyond the image's wires, as they are.
        let carried = wired(
            "",
            "",
            vec![
                wire("52:54:00:00:00:02", "wan"),
                wire("52:54:00:00:00:04", "lan"),
            ],
        );
        let overrides = BTreeMap::from([(1, ("ours".to_owned(), "theirs".to_owned()))]);
        let beyond = [super::qemu::Card {
            address: "52:54:00:00:00:06".to_owned(),
            slot: None,
            network: "beyond".to_owned(),
            dump: None,
        }];
        let cards = super::probers_cards(
            &carried,
            &super::Wiring {
                providers: &[],
                overrides: &overrides,
                beyond: &beyond,
            },
            &|index| PathBuf::from(format!("/run/wire{index}.sock")),
        );
        let seen: Vec<(&str, &str)> = cards
            .iter()
            .map(|card| (card.address.as_str(), card.network.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    "52:54:00:00:00:02",
                    super::qemu::wire(Path::new("/run/wire0.sock"), true).as_str()
                ),
                ("52:54:00:00:00:04", "theirs"),
                ("52:54:00:00:00:06", "beyond"),
            ]
        );
        assert!(
            cards
                .iter()
                .all(|card| card.slot.is_none() && card.dump.is_none())
        );
    }

    #[test]
    fn a_neighbour_s_way_out_is_a_network_the_internet_is_behind_that_it_joins() {
        let networks = "lan\tprovider\t192.168.42.1/24\t42\t-\t-\t52:54:00:00:42:03\ttagged\t-\t-\n\
                        fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t1\n\
                        dsl\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:41:02\tuntagged\t-\t2\n\
                        office\tconsumer\tdhcp\t-\t-\t-\t52:54:00:00:41:03\tuntagged\t-\t-\n";
        assert_eq!(
            super::way_out(networks, "fibre"),
            networks.lines().nth(1),
            "joined by DHCP"
        );
        // A session it dials is not stood for beside it; a network the
        // internet is not behind is no way out; a network it runs neither.
        for network in ["dsl", "office", "lan", "lte"] {
            assert_eq!(super::way_out(networks, network), None, "{network}");
        }
        assert!(super::runs(networks, "lan"));
        assert!(!super::runs(networks, "fibre"));
        assert!(!super::runs(networks, "lte"));
    }

    #[test]
    fn the_world_answers_what_its_neighbours_ask_of_it_once_and_certifies_their_servers() {
        // The desk behind the router: its clocks and its page, beside the
        // router's own world; the vault and the backup are the desk's own
        // test's to stand for, and a line the router's world has is its.
        let own = "resolver\t9.9.9.9\nclock\tptbtime1.ptb.de\n";
        let desk = "resolver\t9.9.9.9\nclock\tptbtime1.ptb.de\nclock\tsth1.nts.netnod.se\n\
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
}
