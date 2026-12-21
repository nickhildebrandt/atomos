// SPDX-License-Identifier: Apache-2.0

//! A boot of the image beside the prober: the wires between them and the
//! project's other machines, the providers in front of the networks it dials,
//! and both machines started and asked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use atomos_config::schema::vault::Unlock;
use atomos_output::Output;
use atomos_qemu::machine::{Capture, Card, HardwareAddress, Network};
use secrecy::{ExposeSecret as _, SecretBox};

use super::building::fitted_for_a_test;
use super::disturbing::{Disturbance, Disturbed, Machines};
use super::handing::{aired, handed, opened};
use super::qemu::Running;
use super::report::Answer;
use super::telling::{
    Counting, Telling, answer_told, answered_by_the_machines, asked_once, last_said, operators_step,
};
use super::{
    ANSWERING, Beside, Besides, Boot, Carried, PROBER_MEMORY, PROBING, STANDING, Shadow, Wiring,
    disturbing, plan, qemu, report, switch,
};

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
    // A neighbour's DNS threat feeds, served as pages: those it fetches
    // without a key, which the test can serve without its vault.
    let fed: Vec<String> = theirs
        .iter()
        .flat_map(|text| {
            atomos_config::expectations::wire::world_read(text)
                .map_or_else(|_| Vec::new(), |read| read.feeds)
        })
        .filter(|fed| fed.entry.is_none())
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

/// What a booted image's test is handed beside the machines: the providers
/// it dials, each with the network it is in front of, and a member of its
/// cluster booted beside it, where one is (decision 0148).
pub(super) type Alongside<'a> = (
    &'a [(&'a str, &'a atomos_pppoe::Concentrator)],
    Option<&'a qemu::Running>,
);

/// Of the machines `running`, started in the order of their `names`, the
/// first that is a member of `cluster`.
fn member_of<'r, 'n, R>(
    names: impl IntoIterator<Item = &'n str>,
    running: &'r [R],
    cluster: &[String],
) -> Option<&'r R> {
    names
        .into_iter()
        .zip(running)
        .find(|(name, _)| cluster.iter().any(|member| member == name))
        .map(|(_, machine)| machine)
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
                        .overrides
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
        besides.provided = self.provided(&all);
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
        waited: impl FnOnce(&qemu::Machine<'_>, Option<&qemu::Machine<'_>>, Alongside<'_>) -> Result<T>,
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
                (self.path, &carried.image.uki),
                self.testd,
            )?),
            (false, shadow, breaking) => Some(self.made(shadow, breaking)?),
        }
        .map(|uki| self.enrolled.signed(uki))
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
        // the networks they run are there when it comes up.
        let besides = self.beside_it(at, &providers)?;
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
        image.stood_in = carried.stood_in(at, "image", self.display)?;
        let dialled: Vec<(&str, &atomos_pppoe::Concentrator)> = carried
            .providers
            .iter()
            .zip(&providers)
            .map(|(provider, (_, concentrator))| (provider.network.as_str(), concentrator))
            .collect();
        // A member of its cluster beside it, where one is, which a
        // disturbance takes away a while (decision 0148).
        let member = member_of(
            self.neighbours
                .iter()
                .map(|neighbour| neighbour.name.as_str()),
            &neighbours,
            &carried.cluster,
        );
        let waited = waited(&image, prober.as_ref(), (&dialled, member));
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

/// The directory in the run's `at` the project's other machines keep their
/// files in -- disks, firmware variables, TPMs, serial lines -- only this
/// user's, as the run's is: a machine of the project may be called what the
/// image or the prober is, and none of its files is theirs.
///
/// # Errors
///
/// Where it cannot be made.
fn beside(at: &Path) -> Result<PathBuf> {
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
    fn neighbours_started(&self, run: &Path, at: &Path, besides: &Besides) -> Result<Vec<Running>> {
        let mut running = Vec::with_capacity(self.neighbours.len());
        for (neighbour, cards) in self.neighbours.iter().zip(&besides.cards) {
            let carried = &neighbour.carried;
            // As its own test boots it: made for a test, which trusts the
            // world the prober signs and certifies -- a router as it ships
            // refuses every name of that world, and its desk gets none.
            let fitted = if carried.fitted {
                carried.image.uki.clone()
            } else {
                neighbour.enrolled.signed(fitted_for_a_test(
                    self.root,
                    (&neighbour.path, &carried.image.uki),
                    self.testd,
                )?)?
            };
            let (disk, sector) = carried.disk(at, &neighbour.name, (&neighbour.path, &fitted))?;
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
                sector,
                memory: carried.memory,
                processors: carried.processors,
                clock: qemu::Clock::under_test(),
                firmware: neighbour.enrolled.firmware(),
                cards: cards.clone(),
                handed: Vec::new(),
                vault,
                credentials: Vec::new(),
                // The disks its mounts and pools look for, as the image
                // under test is given them: its pools wait a minute at boot
                // for the members its ESP lists, where none come.
                stood_in: carried.stood_in(at, &neighbour.name, &neighbour.name)?,
                asked: false,
            };
            running.push(
                machine
                    .start(run, at)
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
) -> Result<Vec<Card>> {
    carried
        .wires
        .iter()
        .enumerate()
        .map(|(index, on)| {
            Ok(Card {
                address: address(&on.prober)?,
                slot: None,
                network: overrides.get(&index).map_or_else(
                    || {
                        providers
                            .iter()
                            .find(|(at, _)| *at == index)
                            .and_then(|(_, provider)| provider.beyond())
                            .map_or_else(
                                || Network::Stream {
                                    socket: wire(index),
                                    listens: true,
                                },
                                Clone::clone,
                            )
                    },
                    |(_, theirs)| theirs.clone(),
                ),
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
fn address(written: &str) -> Result<HardwareAddress> {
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
    (
        Wiring {
            providers,
            overrides,
            beyond,
        },
        memory,
        asked,
        capture,
    ): (Wiring<'_>, Option<std::num::NonZeroU64>, bool, bool),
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
            .enumerate()
            .map(|(index, on)| {
                Ok(Card {
                    address: address(&on.card)?,
                    slot: match on.placed {
                        plan::Placed::Slot(slot) => Some(slot),
                        plan::Placed::Anywhere => None,
                    },
                    // A switch's port where another machine shares the wire.
                    network: overrides.get(&index).map_or_else(
                        || {
                            provider(index).map_or_else(
                                || Network::Stream {
                                    socket: wire(index),
                                    listens: false,
                                },
                                |provider| provider.card().clone(),
                            )
                        },
                        |(ours, _)| ours.clone(),
                    ),
                    capture: capture.then(|| Capture {
                        file: run.join(format!("card{index}.pcap")),
                        length: super::traffic::KEPT,
                    }),
                })
            })
            .collect::<Result<_>>()?,
        handed: Vec::new(),
        vault,
        credentials,
        stood_in: Vec::new(),
        asked,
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
            cards: probers_cards(
                carried,
                &Wiring {
                    providers,
                    overrides,
                    beyond,
                },
                &wire,
            )?,
            handed: handed(run, carried, asking, keys)?,
            vault: None,
            credentials: Vec::new(),
            // Always: the operator's tests are asked on it once the image
            // has answered (Q-186), and every claim it asks while the image
            // breaks it.
            stood_in: Vec::new(),
            asked: true,
        }),
        None => None,
    };
    Ok((image, prober))
}

/// Whether a claim failed of those `said` answers, by lines beginning
/// `prefix`.
fn failed(said: &str, prefix: &str) -> bool {
    said.lines()
        .filter_map(|line| report::answered(line, prefix))
        .any(|claim| matches!(claim.answer, Answer::Failed(_)))
}

/// The prober started, once it says it stands on its wires.
fn standing_prober(prober: &qemu::Machine<'_>, run: &Path) -> Result<Running> {
    let mut running = prober.start(run, run)?;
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
) -> Result<String> {
    let held = report::held(prober_said, "TESTD probed ");
    let image = &mut |line: &str, patience, answered: &dyn Fn(&str) -> bool| {
        image.told(line, patience, answered)
    };
    let prober = &mut |line: &str, patience, answered: &dyn Fn(&str) -> bool| {
        prober.told(line, patience, answered)
    };
    super::flooding::counted((image, prober), floods, &held)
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
    (dialled, member): Alongside<'_>,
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
    let floods = super::flooding::flooded(&carried.claims);
    let flooding = prober
        .filter(|_| !floods.is_empty())
        .map(|_| route.add("Count its connection table around each flood"));
    route.plan();
    let counting = Counting::said(output, answered_by_the_machines(carried, left));

    let mut prober_running = match (standing, prober) {
        (Some(step), Some(prober)) => Some(route.run(step, || standing_prober(prober, run))?),
        _ => None,
    };
    let mut running = route.run(starting, || image.start(run, run))?;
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
    let prober_said = match (flooding, prober_running.as_mut()) {
        (Some(step), Some(prober)) => {
            let counted = route.run(step, || {
                floods_counted((&mut running, prober), &floods, &prober_said)
            })?;
            prober_said + &counted
        }
        _ => prober_said,
    };
    // Disturbed once every claim held (Q-187): a machine whose claims did not
    // all hold fails as it is, and disturbing it would say nothing more.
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
                member,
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

    use atomos_qemu::machine::{Card, Network};
    use secrecy::SecretBox;

    use super::super::tests::{wire, wired};

    #[test]
    fn the_member_beside_the_image_is_the_first_neighbour_of_its_cluster() {
        let cluster = ["node2".to_owned(), "node3".to_owned()];
        let running = [10, 20, 30];
        assert_eq!(
            super::member_of(["gw", "node3", "node2"], &running, &cluster),
            Some(&20)
        );
        assert_eq!(super::member_of(["gw", "desk"], &running, &cluster), None);
        assert_eq!(super::member_of(["node2"], &running, &[]), None);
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
        let refused =
            atomos_journal::said(super::beside(&file).expect_err("no directory").as_ref());
        assert!(refused.starts_with("making "), "{refused}");
    }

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
        let switched = |port: &str| Network::Datagram {
            local: PathBuf::from(format!("/run/{port}.card.sock")),
            remote: PathBuf::from(format!("/run/{port}.switch.sock")),
        };
        let overrides = BTreeMap::from([(1, (switched("ours"), switched("theirs")))]);
        let beyond = [Card {
            address: super::address("52:54:00:00:00:06").expect("an address"),
            slot: None,
            network: switched("beyond"),
            capture: None,
        }];
        let cards = super::probers_cards(
            &carried,
            &super::Wiring {
                providers: &[],
                overrides: &overrides,
                beyond: &beyond,
            },
            &|index| PathBuf::from(format!("/run/wire{index}.sock")),
        )
        .expect("the plan's addresses");
        let seen: Vec<(String, &Network)> = cards
            .iter()
            .map(|card| (card.address.to_string(), &card.network))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    "52:54:00:00:00:02".to_owned(),
                    &Network::Stream {
                        socket: PathBuf::from("/run/wire0.sock"),
                        listens: true
                    }
                ),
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
        let refused = atomos_journal::said(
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
    /// `tests/golden/machine/`; with `ATOMOS_BLESS=1` written as it is
    /// instead, for its diff to be read. What each copy changed of the
    /// command lines before the description is in that directory's README.
    fn golden(case: &str, run: &Path, machine: &atomos_qemu::machine::Machine) {
        let run = run.display().to_string();
        let mut written = machine
            .arguments()
            .expect("a machine QEMU can be told of")
            .join("\n")
            .replace(&run, "<run>");
        written.push('\n');
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/machine")
            .join(case);
        if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
            std::fs::write(&path, written).expect("the golden copy");
            return;
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_else(|_| {
            panic!(
                "{} is not there: write it with ATOMOS_BLESS=1 and read it",
                path.display()
            )
        });
        assert!(
            expected == written,
            "what QEMU is told of {case} is other than {} holds; if that is meant, \
             ATOMOS_BLESS=1 writes it again, for its diff to be read\n{written}",
            path.display()
        );
    }

    #[test]
    fn the_image_alone_is_started_from_its_disk_in_the_sectors_it_is_laid_out_in() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let carried = wired("", "", vec![wire("52:54:00:a1:00:00", "wan")]);
        let overrides = BTreeMap::new();
        let firmware = super::qemu::Firmware {
            variables: Vec::new(),
        };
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
                    providers: &[],
                    overrides: &overrides,
                    beyond: &[],
                },
                None,
                false,
                false,
            ),
        )
        .expect("the image alone");
        assert!(none.is_none(), "no prober");
        assert_eq!(alone.sector, atomos_image::sector::Size::Bytes4096);
    }

    #[test]
    fn a_wire_a_provider_stands_on_is_its_card_for_the_image_and_the_world_beyond_for_the_prober() {
        // A wire a provider stands on is two: the image's card on the
        // provider's, the prober's on the world's side of it.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        let provider = atomos_pppoe::Concentrator::start(
            run,
            atomos_pppoe::Terms {
                account: "atomos".to_owned(),
                password: secrecy::SecretBox::new(Box::from(&b"a test's password"[..])),
                proof: atomos_pppoe::Proof::Pap,
                beyond: true,
            },
        )
        .expect("the provider");
        let providers = [(0, provider)];
        let overrides = BTreeMap::new();
        let firmware = super::qemu::Firmware {
            variables: Vec::new(),
        };
        let (image_disk, prober_disk) =
            (run.join("image.disk.qcow2"), run.join("prober.disk.qcow2"));
        let wiring = || {
            (
                super::Wiring {
                    providers: &providers,
                    overrides: &overrides,
                    beyond: &[],
                },
                None,
                false,
                false,
            )
        };
        let carried = wired("", "", vec![wire("52:54:00:a1:00:00", "wan")]);
        let (image, prober) = super::machines(
            &carried,
            (run, &firmware),
            (
                (&image_disk, atomos_image::sector::Size::Bytes512),
                None,
                Vec::new(),
            ),
            Some((&prober_disk, &firmware, "image", super::Beside::default())),
            wiring(),
        )
        .expect("both machines");
        assert_eq!(&image.cards[0].network, providers[0].1.card());
        assert_eq!(
            Some(&prober.expect("a prober").cards[0].network),
            providers[0].1.beyond()
        );
        // An image whose card's address is none: a plan of another rule
        // than the description's, refused before anything is started.
        let mut unwritten = wire("52:54:00:a1:00:00", "wan");
        unwritten.card = "52:54:00:00:00:0G".to_owned();
        let refused = super::machines(
            &wired("", "", vec![unwritten]),
            (run, &firmware),
            (
                (&image_disk, atomos_image::sector::Size::Bytes512),
                None,
                Vec::new(),
            ),
            None,
            wiring(),
        )
        .map(drop)
        .expect_err("no address");
        let said = atomos_journal::said(refused.as_ref());
        assert!(said.contains("is no hardware address"), "{said}");
    }

    #[test]
    fn the_image_and_the_prober_are_told_to_qemu_as_their_golden_copies_say() {
        // As a run describes them: the image on a wire it is bound to by
        // its card's address and one bound to a slot, which another machine
        // shares through a switch; every frame of its cards kept; its vault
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
        let switched = |port: &str| Network::Datagram {
            local: run.join(format!("lan-{port}.card.sock")),
            remote: run.join(format!("lan-{port}.switch.sock")),
        };
        let overrides = BTreeMap::from([(1, (switched("0"), switched("1")))]);
        let firmware = super::qemu::Firmware {
            variables: Vec::new(),
        };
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
                    providers: &[],
                    overrides: &overrides,
                    beyond: &[],
                },
                None,
                true,
                true,
            ),
        )
        .expect("both machines");
        let mut image = image;
        image.clock = super::qemu::Clock::Real;
        image.stood_in = carried
            .stood_in(run, "image", "the image")
            .expect("its stand-in");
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
            asked: false,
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
        // neighbour's vault, which is not the test's to open.
        let router = "resolver\t9.9.9.9\tdns.quad9.net\nfeed\tfeodo\t-\nfeed\turlhaus\tabuse-ch\n";
        let (world, certified) = super::beside_worlds("", [router].into_iter());
        assert_eq!(
            world,
            "page\tfeodotracker.abuse.ch\t443\t/downloads/ipblocklist_recommended.txt\t200\t\
             # The test world's list.\\n192.88.99.66\\n\nresolver\t9.9.9.9\tdns.quad9.net\n"
        );
        assert_eq!(certified, ["feodotracker.abuse.ch"]);
    }

    #[test]
    fn a_machine_is_disturbed_only_once_every_claim_of_its_held() {
        let held = "TESTD ok system:hostname/live [hostname:4]\n\
                    TESTD probed failed services:ntp/dmz [networks.role:31]\tno answer\n";
        assert!(!super::failed(held, "TESTD "));
        assert!(super::failed(held, "TESTD probed "));
        assert!(!super::failed("", "TESTD "));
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
            atomos_journal::said(error.as_ref())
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
        carried.wires[0].carries.push(("lan".to_owned(), false));
        assert!(
            refused(&carried).contains("on a wire that carries 1 more network(s)"),
            "{}",
            refused(&carried)
        );
    }
}
