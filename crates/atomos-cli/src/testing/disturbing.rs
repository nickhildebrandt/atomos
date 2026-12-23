// SPDX-License-Identifier: Apache-2.0

//! The disturbed world (Q-148, Q-187): what is done to a machine once every
//! claim about it held -- every wired segment it is on delayed, and then lossy,
//! every claim asked while it is and again once it is clear (M3.175), its
//! cables pulled out and plugged back, its
//! provider hanging up on a line gone dead, the access points of its WLANs
//! off the air, DHCP and the world's resolvers gone for a while, its
//! writable layer and each pool filled until a write is refused and emptied
//! again (Q-265), its reset button pressed, a clean reboot -- each
//! followed by a round of every claim on both machines, which has to hold
//! again as it held before. Every disturbance by default where the machine
//! depends on what it disturbs; an option leaves out one, or all of them.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;
use atomos_cli::arguments::LeftOut;
use atomos_output::{Output, Summary};
use atomos_provider_simulator::Concentrator;

use super::failing_over;
use super::impairment::{Conditions, Impairment};
use super::plan::World;
use super::qemu::{self, Asked, Running};
use super::report;

/// One thing done to a machine, in the order they are done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disturbance {
    /// The long run (Q-266): left alone for [`LIVED`] of the host's on the
    /// virtual clock, which a machine's own time races ahead on while it
    /// idles -- some eight hours of its own (measurement 0108), every short
    /// period of it run several times.
    Time,
    /// Every frame on every wired segment it is on held a while, by
    /// [`Impairment::DELAY`]: every claim asked meanwhile, and again once
    /// the link is clear (M3.175).
    Delay,
    /// Every frame on every wired segment it is on lost with a chance of one in a
    /// hundred, by [`Impairment::LOSS`]: every claim asked meanwhile, and
    /// again once the link is clear (M3.175).
    Loss,
    /// Every cable pulled out, and plugged back after
    /// [`PULLED`](failing_over::PULLED).
    Cables,
    /// Every provider it dials hanging up, its line dead for [`DEAD`] and
    /// back: noticed by the machine, which dials again.
    Provider,
    /// The access point of every WLAN it joins off the air for
    /// [`SILENT`], and on it again: noticed by the machine, which joins
    /// again.
    Air,
    /// The first of several ways out (Q-272) gone, its cable pulled out:
    /// the machine's traffic leaves by the next within
    /// [`FAILING_OVER`](failing_over::FAILING_OVER); and plugged back, by the
    /// first again within [`FAILING_BACK`](failing_over::FAILING_BACK).
    Uplink,
    /// The DHCP server of every network it joins by DHCP gone for
    /// [`LEASELESS`], longer than a lease, and back.
    Dhcp,
    /// The world's resolvers, and every one a network names, gone for
    /// [`UNANSWERED`] and back.
    Dns,
    /// Its writable layer and each pool filled in turn until a write is
    /// refused, held a moment and emptied (Q-265): what it is to come back
    /// from once a place it writes to was full.
    Disk,
    /// The reset button: started again at once, nothing shut down -- a
    /// machine that lost its power for a moment.
    Reset,
    /// Started again cleanly, as an operator restarts it.
    Reboot,
}

impl Disturbance {
    /// Every disturbance, in the order they are done: what the world does to
    /// the machine before what is done to the machine itself, whose boot
    /// asks once more whether it came back from them.
    const ALL: [Self; 12] = [
        Self::Time,
        Self::Delay,
        Self::Loss,
        Self::Cables,
        Self::Provider,
        Self::Air,
        Self::Uplink,
        Self::Dhcp,
        Self::Dns,
        Self::Disk,
        Self::Reset,
        Self::Reboot,
    ];

    /// Those a run does: every one there is anything to do for, given what
    /// of the world the machine depends on, and that it was not told to
    /// leave out.
    pub(crate) fn chosen(left_out: &[LeftOut], world: World) -> Vec<Self> {
        if left_out.contains(&LeftOut::Disturbing) {
            return Vec::new();
        }
        Self::ALL
            .into_iter()
            .filter(|disturbance| disturbance.applies(world))
            .filter(|disturbance| !left_out.contains(&disturbance.left_out_by()))
            .collect()
    }

    /// Whether there is anything to do for it on a machine that depends on
    /// `world`.
    fn applies(self, world: World) -> bool {
        match self {
            // Only where its time races: on the real clock, an hour is an
            // hour, and nothing of a year in it.
            Self::Time => qemu::Clock::under_test() == qemu::Clock::Virtual,
            Self::Cables | Self::Disk | Self::Reset | Self::Reboot => true,
            // Only where it is on a wire: a machine of no wire has no link
            // to degrade, and a WLAN's air runs through no switch (M3.187).
            Self::Delay | Self::Loss => world.wired,
            Self::Provider => world.dials,
            Self::Air => world.aired,
            Self::Uplink => world.ways_out,
            Self::Dhcp => world.leases,
            Self::Dns => world.resolves,
        }
    }

    /// How it degrades the links of every wired segment the machine is on, where
    /// it does.
    fn impairment(self) -> Option<Impairment> {
        match self {
            Self::Delay => Some(Impairment::DELAY),
            Self::Loss => Some(Impairment::LOSS),
            Self::Time
            | Self::Cables
            | Self::Provider
            | Self::Air
            | Self::Uplink
            | Self::Dhcp
            | Self::Dns
            | Self::Disk
            | Self::Reset
            | Self::Reboot => None,
        }
    }

    /// The word that leaves it out.
    fn left_out_by(self) -> LeftOut {
        match self {
            Self::Time => LeftOut::Time,
            Self::Delay => LeftOut::Delay,
            Self::Loss => LeftOut::Loss,
            Self::Cables => LeftOut::Cables,
            Self::Provider => LeftOut::Provider,
            Self::Air => LeftOut::Air,
            Self::Uplink => LeftOut::Uplink,
            Self::Dhcp => LeftOut::Dhcp,
            Self::Dns => LeftOut::Dns,
            Self::Disk => LeftOut::Disk,
            Self::Reset => LeftOut::Reset,
            Self::Reboot => LeftOut::Reboot,
        }
    }

    /// Its step, as the route names it.
    fn step(self) -> &'static str {
        match self {
            Self::Time => "Leave it some eight hours of its own, and ask every claim again",
            Self::Delay => {
                "Delay every frame on its wired segments, ask every claim meanwhile, clear the delay, \
                 and ask every claim again"
            }
            Self::Loss => {
                "Lose a frame in a hundred on its wired segments, ask every claim meanwhile, clear the \
                 loss, and ask every claim again"
            }
            Self::Cables => "Pull every cable out and plug it back, and ask every claim again",
            Self::Provider => {
                "Hang its provider up, leave the line dead a while, and ask every claim again"
            }
            Self::Air => "Take its access points off the air a while, and ask every claim again",
            Self::Uplink => {
                "Pull the cable of its first way out, see it go out by the next, plug it back, \
                 see it come back, and ask every claim again"
            }
            Self::Dhcp => "Take DHCP away for longer than a lease, and ask every claim again",
            Self::Dns => "Take the world's resolvers away a while, and ask every claim again",
            Self::Disk => {
                "Fill its writable layer and each pool, empty them, and ask every claim again"
            }
            Self::Reset => "Press its reset button, and ask every claim again",
            Self::Reboot => "Reboot it, and ask every claim again",
        }
    }

    /// What was done, as the summary says it.
    fn done(self) -> String {
        match self {
            Self::Delay => Impairment::DELAY.to_string(),
            Self::Loss => Impairment::LOSS.to_string(),
            Self::Time => "some eight hours of its own passed".to_owned(),
            Self::Cables => "every cable pulled out and plugged back".to_owned(),
            Self::Provider => "its provider hung up, its line dead".to_owned(),
            Self::Air => "its access points off the air".to_owned(),
            Self::Uplink => "its first way out gone and back".to_owned(),
            Self::Dhcp => "DHCP gone for longer than a lease".to_owned(),
            Self::Dns => "the world's resolvers gone".to_owned(),
            Self::Disk => "its writable layer and each pool filled and emptied".to_owned(),
            Self::Reset => "its reset button pressed".to_owned(),
            Self::Reboot => "rebooted".to_owned(),
        }
    }
}

/// How long a machine is given to answer every claim again after it was
/// disturbed: it may be starting again, and its claims settling.
const RECOVERING: Duration = Duration::from_mins(5);

/// How long the long run leaves a machine to itself (Q-266): three
/// quarters of the hour it is given, the rest its boot and its answers. On
/// the virtual clock a machine's hour of idling passes in about two minutes
/// (measurement 0061), but the router of the long run, never idle for long,
/// lives some ten of its seconds to one of the host's: eight to nine of its
/// hours (measurement 0108).
const LIVED: Duration = Duration::from_mins(45);

/// How long an operator's own test is given, asked once more.
const A_TEST: Duration = Duration::from_mins(2);

/// How long a provider's line stays dead: longer than the machine takes to
/// notice -- its keepalive asks every ten seconds and gives up after three
/// unanswered.
const DEAD: Duration = Duration::from_secs(45);

/// How long the access points stay off the air: as long as one takes to
/// start again, and long enough that the machine has given up on it and
/// looks for it anew.
const SILENT: Duration = Duration::from_mins(1);

/// How long DHCP stays gone: the prober's lease, a minute, and half a minute
/// more, so that the machine's runs out without a server to renew it.
const LEASELESS: Duration = Duration::from_secs(90);

/// How long the world's resolvers stay gone.
const UNANSWERED: Duration = Duration::from_secs(30);

/// How long the machine is given to fill each place it writes to and empty
/// it again: its daemon gives one five minutes, and a machine has its
/// writable layer and a pool or two.
const FILLED: Duration = Duration::from_mins(15);

/// What came of one disturbance: the claims that held before it and do not
/// again, each with where it was written.
#[derive(Debug)]
pub(crate) struct Disturbed {
    what: Disturbance,
    lost: Vec<(String, String)>,
    /// Of a disturbance that holds while every claim is asked: the claims
    /// that held before it and not while it held, each with where it was
    /// written.
    meanwhile: Vec<(String, String)>,
    /// And those of them that cannot hold while it does by their nature,
    /// each with where it was written and why ([`super::impairment::beyond_the_link`]):
    /// said, never failed.
    beyond: Vec<(String, String, String)>,
    /// What was measured of it, where something was: how long the machine
    /// took to go out by the next way out, and by the first again; what the
    /// degraded link did to the frames it was handed; or, of the disk, each
    /// place filled.
    took: Option<String>,
}

impl Disturbed {
    /// Whether every claim held meanwhile, where it was asked, and again.
    pub(crate) fn recovered(&self) -> bool {
        self.lost.is_empty() && self.meanwhile.is_empty()
    }
}

/// The machines as they run, how many cards the image has, and the
/// providers it dials, each with the network it is in front of.
pub(crate) struct Machines<'a> {
    pub(crate) image: &'a mut Running,
    pub(crate) cards: usize,
    pub(crate) prober: Option<&'a mut Running>,
    pub(crate) dialled: &'a [(&'a str, &'a Concentrator)],
    /// What is failed of several ways out, where it has them (Q-272).
    pub(crate) failover: Option<super::plan::Failover>,
    /// The links of every wired segment the image is on, which a delay or a loss
    /// degrades.
    pub(crate) links: &'a Conditions,
    /// The image's claims, as the claims file says them: what a degraded
    /// link lets hold is read from their kinds.
    pub(crate) claims: &'a str,
}

/// Do each of `chosen` to the machine, one after the other, each followed by
/// every claim asked again on both machines: what held in the first round,
/// `held`, has to hold again.
///
/// # Errors
///
/// A machine that cannot be disturbed or that does not answer again in time.
pub(crate) fn disturbed(
    output: &Output,
    display: &str,
    machines: &mut Machines<'_>,
    held: &BTreeMap<String, String>,
    chosen: &[Disturbance],
) -> Result<Vec<Disturbed>> {
    let route = output.route(format!("Disturb {display}"));
    let steps: Vec<usize> = chosen.iter().map(|what| route.add(what.step())).collect();
    route.plan();
    let mut out = Vec::with_capacity(chosen.len());
    for (what, step) in chosen.iter().zip(steps) {
        out.push(route.run(step, || once(*what, machines, held))?);
    }
    Ok(out)
}

/// The long run: `image` left to itself for [`LIVED`], and then asked every
/// claim again -- the world keeping its clock all along, as the prober
/// keeps the machine's time on the virtual clock (decision 0132).
fn lived(image: &mut Running) -> Result<()> {
    std::thread::sleep(LIVED);
    image.tell("ask")
}

/// One disturbance, and the rounds after it.
fn once(
    what: Disturbance,
    machines: &mut Machines<'_>,
    held: &BTreeMap<String, String>,
) -> Result<Disturbed> {
    // A degraded link holds while every claim is asked; what came of it
    // meanwhile, and what the link did.
    let (meanwhile, beyond, mut took) = match what.impairment() {
        Some(impairment) => {
            let (links, claims, dialled) = (machines.links, machines.claims, machines.dialled);
            let asking = Asking {
                image: &mut *machines.image,
                prober: probing(&mut machines.prober),
                dialled,
            };
            let (meanwhile, beyond, counted) = degraded(impairment, asking, (links, claims), held)?;
            (meanwhile, beyond, Some(counted))
        }
        None => (Vec::new(), Vec::new(), None),
    };
    let image = &mut *machines.image;
    let from = image.said().len();
    // Where each session is now, which one dialled again after the
    // disturbance is not.
    let before: Vec<_> = machines
        .dialled
        .iter()
        .map(|(_, provider)| provider.machine_at())
        .collect();
    match what {
        Disturbance::Time => lived(image)?,
        Disturbance::Uplink => {
            took = Some(failing_over::failed_over(
                image,
                machines.failover.as_ref(),
                held,
            )?);
        }
        Disturbance::Cables => failing_over::unplugged(image, machines.cards)?,
        Disturbance::Provider => {
            hung_up(machines.dialled);
            image.tell("ask")?;
        }
        // Cleared already: asked once more, as after any other.
        Disturbance::Delay | Disturbance::Loss => image.tell("ask")?,
        Disturbance::Air => {
            aired(image, false)?;
            std::thread::sleep(SILENT);
            aired(image, true)?;
            image.tell("ask")?;
        }
        Disturbance::Dhcp | Disturbance::Dns => {
            let (service, gone) = if what == Disturbance::Dhcp {
                ("dhcp", LEASELESS)
            } else {
                ("dns", UNANSWERED)
            };
            let prober = machines
                .prober
                .as_deref_mut()
                .ok_or_else(|| anyhow::anyhow!("no prober serves the world it would take away"))?;
            served(prober, "gone", service)?;
            std::thread::sleep(gone);
            served(prober, "back", service)?;
            image.tell("ask")?;
        }
        Disturbance::Disk => {
            took = Some(filled(image, from, held)?);
            image.tell("ask")?;
        }
        // Each started again in place -- QEMU, told a machine ends when it
        // reboots, ends it at a reset too -- and told so again after: a
        // machine that reboots when nobody asked it to still ends its test.
        Disturbance::Reset => {
            image.reboots_in_place(true)?;
            image.reset()?;
        }
        Disturbance::Reboot => {
            image.reboots_in_place(true)?;
            image.tell("reboot")?;
        }
    }
    told_early(
        what,
        image,
        machines.prober.as_deref_mut(),
        machines.dialled,
        &before,
    )?;
    // Its round: asked for after the cables, and the first round of a boot
    // after a reset or a reboot -- each ending in its summary.
    let said = image.until("every claim answered again", RECOVERING, |said| {
        said.get(from..)
            .is_some_and(|since| report::summed_up(since, "TESTD "))
    })?;
    if what != Disturbance::Cables {
        image.reboots_in_place(false)?;
    }
    let round = said.get(from..).unwrap_or_default().to_owned();
    let again = asked_again(&round, probing(&mut machines.prober), machines.dialled)?;
    let lost = held
        .iter()
        .filter(|(id, _)| !again.contains_key(*id))
        .map(|(id, origin)| (id.clone(), origin.clone()))
        .collect();
    Ok(Disturbed {
        what,
        lost,
        meanwhile,
        beyond,
        took,
    })
}

/// The claims that held of the image's `round` -- what it said of its
/// round, to its summary -- and of the prober's round after it, asked now,
/// with the operator's own tests the prober asks, once each again.
fn asked_again(
    round: &str,
    prober: Option<&mut dyn Asked>,
    dialled: &[(&str, &Concentrator)],
) -> Result<BTreeMap<String, String>> {
    let mut again = report::held(round, "TESTD ");
    if let Some(prober) = prober {
        told_where(prober, dialled)?;
        let from = prober.said().len();
        prober.tell("ask")?;
        let said = prober.until("the prober's round again", RECOVERING, &|said| {
            said.get(from..)
                .is_some_and(|since| report::summed_up(since, "TESTD probed "))
        })?;
        again.extend(report::held(
            said.get(from..).unwrap_or_default(),
            "TESTD probed ",
        ));
        for id in report::left_to_the_prober(round) {
            let line = prober.told(&format!("ask {id}"), A_TEST, &|line| {
                report::answered(line, "TESTD probed ").is_some_and(|claim| claim.id == id)
            })?;
            again.extend(report::held(&line, "TESTD probed "));
        }
    }
    Ok(again)
}

/// The prober, where there is one, as a round asks it.
fn probing<'m>(prober: &'m mut Option<&mut Running>) -> Option<&'m mut dyn Asked> {
    prober.as_deref_mut().map(|prober| prober as &mut dyn Asked)
}

/// The machines a round under a degraded link asks: the image, the prober
/// where there is one, and the providers whose sessions the prober is told
/// of.
struct Asking<'a> {
    image: &'a mut dyn Asked,
    prober: Option<&'a mut dyn Asked>,
    dialled: &'a [(&'a str, &'a Concentrator)],
}

/// Every segment the image is on degraded by `impairment`, every claim of
/// both machines asked meanwhile, and the links cleared -- whether the
/// round ended or not. The claims of `held` that did not hold meanwhile,
/// apart from those that cannot on such a link by their nature, which are
/// said with why; and what the links did to the frames they were handed.
#[expect(
    clippy::type_complexity,
    reason = "the three parts of a disturbance's outcome, each named where it is taken apart"
)]
fn degraded(
    impairment: Impairment,
    asking: Asking<'_>,
    (links, claims): (&Conditions, &str),
    held: &BTreeMap<String, String>,
) -> Result<(Vec<(String, String)>, Vec<(String, String, String)>, String)> {
    links.impose(impairment);
    let asked = asked_meanwhile(asking);
    let counted = links.clear();
    let (lost, beyond) = judged(
        held,
        &asked?,
        &super::impairment::beyond_the_link(claims, impairment),
    );
    Ok((lost, beyond, counted.said(impairment)))
}

/// The claims of `held` that did not hold `meanwhile`, each with where it
/// was written: those `natural` says cannot on the link apart, each with
/// why.
#[expect(
    clippy::type_complexity,
    reason = "the claims that failed and those excused, each named where it is taken apart"
)]
fn judged(
    held: &BTreeMap<String, String>,
    meanwhile: &BTreeMap<String, String>,
    natural: &BTreeMap<String, String>,
) -> (Vec<(String, String)>, Vec<(String, String, String)>) {
    let (mut lost, mut beyond) = (Vec::new(), Vec::new());
    for (id, origin) in held.iter().filter(|(id, _)| !meanwhile.contains_key(*id)) {
        match natural.get(id) {
            Some(why) => beyond.push((id.clone(), origin.clone(), why.clone())),
            None => lost.push((id.clone(), origin.clone())),
        }
    }
    (lost, beyond)
}

/// Every claim of both machines asked while the links are degraded: the
/// image told on its line, which crosses no link, and its round waited for
/// to its summary, then the prober's.
fn asked_meanwhile(asking: Asking<'_>) -> Result<BTreeMap<String, String>> {
    let Asking {
        image,
        prober,
        dialled,
    } = asking;
    let from = image.said().len();
    image.tell("ask")?;
    let said = image.until("every claim answered meanwhile", RECOVERING, &|said| {
        said.get(from..)
            .is_some_and(|since| report::summed_up(since, "TESTD "))
    })?;
    asked_again(said.get(from..).unwrap_or_default(), prober, dialled)
}

/// Each place the machine writes to filled and emptied by its daemon
/// (Q-265), a pool's room watch asked while it was full (Q-296) -- what it
/// said since `from` of each, as the summary says it ([`each_filled`]), of
/// every pool whose room claim held before.
fn filled(image: &mut Running, from: usize, held: &BTreeMap<String, String>) -> Result<String> {
    let line = image.told("full", FILLED, |line| line.contains("TESTD full done"))?;
    let said = image.said();
    each_filled(said.get(from..).unwrap_or(&line), &pools_of(held))
}

/// The pools of the claims that held, `held`, by name: each whose room is
/// claimed.
fn pools_of(held: &BTreeMap<String, String>) -> Vec<&str> {
    held.keys()
        .filter_map(|id| id.strip_prefix(ROOM_CLAIM))
        .collect()
}

/// The claim of each pool's room, before the pool's name: the configuration
/// declares a pool, and its room is claimed (atomos-config's expectations).
const ROOM_CLAIM: &str = "storage:room/";

/// The places the daemon said in `since` it filled, `filled: upper, pool
/// data at /srv` -- or, where it could not fill one, or a pool's watch did
/// not say it was full, why, after the place: each it could not says so
/// after a tab. And each of `pools` among them: a pool the daemon said
/// nothing of was never full.
fn each_filled(since: &str, pools: &[&str]) -> Result<String> {
    let said: Vec<&str> = since
        .lines()
        .filter_map(|line| line.split_once("TESTD full ").map(|(_, after)| after))
        .filter(|after| *after != "done")
        .collect();
    let unfilled: Vec<&str> = said
        .iter()
        .copied()
        .filter(|after| after.contains('\t'))
        .collect();
    if !unfilled.is_empty() {
        anyhow::bail!(
            "a place it writes to was not filled, or not seen full: {}",
            unfilled.join("; ").replace('\t', ": ")
        );
    }
    // Each once, though the console may carry a line twice: as the daemon
    // said it, and as the journal gives it back.
    let mut places: Vec<&str> = Vec::new();
    for place in said
        .iter()
        .filter_map(|after| after.rsplit_once(' ').map(|(place, _)| place))
    {
        if !places.contains(&place) {
            places.push(place);
        }
    }
    let unsaid: Vec<&str> = pools
        .iter()
        .copied()
        .filter(|pool| {
            !places.iter().any(|place| {
                place
                    .strip_prefix("pool ")
                    .and_then(|of| of.split_once(' '))
                    .is_some_and(|(name, _)| name == *pool)
            })
        })
        .collect();
    if !unsaid.is_empty() {
        anyhow::bail!(
            "a pool it has was never filled, the daemon saying nothing of it: {}",
            unsaid.join(", ")
        );
    }
    Ok(format!("filled: {}", places.join(", ")))
}

/// What the prober serves of the world taken away, or given back: `word`
/// is `gone` or `back`, `service` `dhcp` or `dns`.
fn served(prober: &mut Running, word: &str, service: &str) -> Result<()> {
    let told = format!("TESTD probed {word} {service}");
    let line = prober.told(&format!("{word} {service}"), A_TEST, |line| {
        line.contains(&told)
    })?;
    if let Some((_, why)) = line.split_once('\t') {
        anyhow::bail!("the prober could not do {word} {service}: {why}");
    }
    Ok(())
}

/// The access points the machine's own daemon stands for taken off the air,
/// or put back on it.
fn aired(image: &mut Running, on: bool) -> Result<()> {
    let word = if on { "on" } else { "off" };
    let told = format!("TESTD air {word}");
    // Where the console has it, after the journal's stamp: the whole of it,
    // or with why after a tab.
    let after = |line: &str| {
        line.split_once(&told)
            .map(|(_, after)| after.to_owned())
            .filter(|after| after.is_empty() || after.starts_with('\t'))
    };
    let line = image.told(&format!("air {word}"), A_TEST, |line| after(line).is_some())?;
    if let Some(why) = after(&line)
        .as_deref()
        .and_then(|after| after.strip_prefix('\t'))
    {
        anyhow::bail!("its access points could not be put {word} the air: {why}");
    }
    Ok(())
}

/// Every provider the machine dials hung up, its line dead a while, and
/// back -- until the machine has dialled again: its round once it has, as a
/// session that takes the round's whole settling to come up would have its
/// claims asked before it.
fn hung_up(dialled: &[(&str, &Concentrator)]) {
    for (_, provider) in dialled {
        provider.hang_up();
        provider.go_silent();
    }
    std::thread::sleep(DEAD);
    for (_, provider) in dialled {
        provider.speak_again();
    }
    let started = std::time::Instant::now();
    while dialled
        .iter()
        .any(|(_, provider)| provider.machine_at().is_none())
        && started.elapsed() < RECOVERING
    {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The prober told where the machine is as soon as a session dialled again
/// after `what` is up, rather than after the machine's round: what the
/// machine asks itself may need the world to have found it there -- the
/// record its domain is kept as, which the world's provider holds to the
/// address the session brought. Waited for as its console is, every session at another address than
/// `before`: a vault that asks for its passphrase there is answered while it
/// is waited for. One that does not come up is told after the round.
fn told_early(
    what: Disturbance,
    image: &mut Running,
    prober: Option<&mut Running>,
    dialled: &[(&str, &Concentrator)],
    before: &[Option<std::net::Ipv4Addr>],
) -> Result<()> {
    let Some(prober) = prober else {
        return Ok(());
    };
    let redials = matches!(
        what,
        Disturbance::Provider | Disturbance::Reset | Disturbance::Reboot
    );
    let up_again = |_: &str| {
        dialled
            .iter()
            .zip(before)
            .all(|((_, provider), was)| provider.machine_at().is_some_and(|at| Some(at) != *was))
    };
    if redials
        && image
            .until("its sessions dialed again", RECOVERING, up_again)
            .is_ok()
    {
        told_where(prober, dialled)?;
    }
    Ok(())
}

/// The prober told where the machine is on each network it dials: a session
/// dialled again after a disturbance is handed the next address, as a
/// provider's are, and the world asks the machine there. A session that is
/// not up is waited for; one that does not come up is left as it was, and
/// what the world asks of the machine there fails.
fn told_where(prober: &mut dyn Asked, dialled: &[(&str, &Concentrator)]) -> Result<()> {
    for (network, provider) in dialled {
        let started = std::time::Instant::now();
        let at = loop {
            match provider.machine_at() {
                Some(at) => break Some(at),
                None if started.elapsed() < A_TEST => {
                    std::thread::sleep(Duration::from_secs(1));
                }
                None => break None,
            }
        };
        let Some(at) = at else { continue };
        let told = format!("TESTD probed at {network} {at}");
        let line = prober.told(&format!("at {network} {at}"), A_TEST, &|line| {
            line.contains(&told)
        })?;
        if let Some((_, why)) = line.split_once('\t') {
            anyhow::bail!("the prober could not follow the machine to {at} on {network}: {why}");
        }
    }
    Ok(())
}

/// The summary of what was done to `display`, and what did not hold while
/// it was done or again after it -- and, apart, what cannot hold on a
/// degraded link by its nature, which fails nothing.
pub(crate) fn summary(display: &str, disturbed: &[Disturbed]) -> Summary {
    let recovered = disturbed.iter().all(Disturbed::recovered);
    let mut summary = Summary::new(if recovered {
        "Disturbing passed"
    } else {
        "Disturbing FAILED"
    });
    summary.row(["Image", display]);
    for done in disturbed {
        let mut came: Vec<String> = done.took.iter().cloned().collect();
        if done.what.impairment().is_some() {
            came.push(if done.meanwhile.is_empty() {
                "every claim held meanwhile".to_owned()
            } else {
                format!("{} did not hold meanwhile", done.meanwhile.len())
            });
        }
        if !done.beyond.is_empty() {
            came.push(format!("{} cannot on such a link", done.beyond.len()));
        }
        came.push(if done.lost.is_empty() {
            "every claim held again".to_owned()
        } else {
            format!("{} did not hold again", done.lost.len())
        });
        summary.row([done.what.done(), came.join("; ")]);
    }
    let mut section = |title: &str, rows: &dyn Fn(&Disturbed) -> Vec<[String; 3]>| {
        let rows: Vec<[String; 3]> = disturbed.iter().flat_map(rows).collect();
        if !rows.is_empty() {
            summary.section(title);
            for row in rows {
                summary.row(row);
            }
        }
    };
    section("Not held meanwhile", &|done| {
        done.meanwhile
            .iter()
            .map(|(id, origin)| [id.clone(), origin.clone(), done.what.done()])
            .collect()
    });
    section("Not held again", &|done| {
        done.lost
            .iter()
            .map(|(id, origin)| [id.clone(), origin.clone(), done.what.done()])
            .collect()
    });
    section("Not to hold on a degraded link", &|done| {
        done.beyond
            .iter()
            .map(|(id, origin, why)| [id.clone(), origin.clone(), why.clone()])
            .collect()
    });
    summary
}

/// A machine under QEMU, as a disturbance of its ways out asks it.
impl failing_over::Wire for Running {
    fn cable(&mut self, card: usize, plugged: bool) -> Result<()> {
        Running::cable(self, card, plugged)
    }

    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn pause(&mut self, how_long: Duration) {
        std::thread::sleep(how_long);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_output::Summary;

    use super::{Disturbance, Disturbed, LeftOut, World, summary};

    #[test]
    fn each_place_the_daemon_filled_is_said_and_one_it_could_not_with_why() {
        // Each line as the daemon said it, and once more as the journal
        // gives it back to the console.
        let filled = "TESTD full upper 1073741824\r\n\
                      [ 9.1] atomos-testd[1]: TESTD full upper 1073741824\r\n\
                      TESTD full pool data at /srv/home 1006632960\nTESTD full done\n";
        assert_eq!(
            super::each_filled(filled, &["data"]).expect("each filled"),
            "filled: upper, pool data at /srv/home"
        );
        // A pool filled through the daemon's own dataset is a pool filled.
        assert_eq!(
            super::each_filled(
                "TESTD full upper 1\nTESTD full pool tank through tank/atomos-full 2\n\
                 TESTD full done\n",
                &["tank"]
            )
            .expect("each filled"),
            "filled: upper, pool tank through tank/atomos-full"
        );
        // The pools: those whose room claim held, and no other claim's.
        let held: BTreeMap<String, String> = [
            "storage:room/data",
            "storage:room/tank",
            "storage:room_watched/data",
            "storage:disks/more",
        ]
        .map(|id| (id.to_owned(), "pools.name:1".to_owned()))
        .into_iter()
        .collect();
        assert_eq!(super::pools_of(&held), ["data", "tank"]);
        // A pool the configuration declares that the daemon said nothing of
        // -- one it did not find -- was never full: refused. A pool whose
        // name begins another's is not that pool.
        let why = super::each_filled(filled, &["data", "dat", "more"])
            .expect_err("two pools never filled");
        assert_eq!(
            why.to_string(),
            "a pool it has was never filled, the daemon saying nothing of it: dat, more"
        );
        let why = super::each_filled(
            "TESTD full upper 1073741824\nTESTD full pool data at /srv/home\tits room watch, \
             atomos-pool-room-data.service, passed on the full pool\nTESTD full done\n",
            &["data"],
        )
        .expect_err("the pool was not seen full");
        assert_eq!(
            why.to_string(),
            "a place it writes to was not filled, or not seen full: pool data at /srv/home: its \
             room watch, atomos-pool-room-data.service, passed on the full pool"
        );
    }

    #[test]
    fn each_disturbance_is_a_step_of_its_own_said_as_done_and_left_out_by_its_own_word() {
        let steps: Vec<&str> = Disturbance::ALL.iter().map(|what| what.step()).collect();
        let done: Vec<String> = Disturbance::ALL.iter().map(|what| what.done()).collect();
        let words: Vec<LeftOut> = Disturbance::ALL
            .iter()
            .map(|what| what.left_out_by())
            .collect();
        for (index, step) in steps.iter().enumerate() {
            // Each step ends where every one does: every claim asked again.
            assert!(step.ends_with(", and ask every claim again"), "{step}");
            assert!(!steps[..index].contains(step), "{step} twice");
            assert!(
                !done[..index].contains(&done[index]),
                "{} twice",
                done[index]
            );
            assert!(
                !words[..index].contains(&words[index]),
                "{:?} twice",
                words[index]
            );
        }
        assert_eq!(
            Disturbance::Uplink.step(),
            "Pull the cable of its first way out, see it go out by the next, plug it back, see \
             it come back, and ask every claim again"
        );
        assert_eq!(Disturbance::Time.left_out_by(), LeftOut::Time);
        assert_eq!(Disturbance::Reboot.done(), "rebooted");
        // A degraded link said by its profile and where it is from; only
        // the two that degrade one have one.
        assert_eq!(Disturbance::Delay.left_out_by(), LeftOut::Delay);
        assert_eq!(Disturbance::Loss.left_out_by(), LeftOut::Loss);
        assert_eq!(
            Disturbance::Delay.done(),
            "every wired segment's frames held 75 to 125 ms (ITU-T Y.1541 class 0)"
        );
        assert_eq!(
            Disturbance::Loss.done(),
            "every wired segment's frames lost at 1.00 % (3GPP TS 23.203 QCI 1)"
        );
        let degrading: Vec<Disturbance> = Disturbance::ALL
            .into_iter()
            .filter(|what| what.impairment().is_some())
            .collect();
        assert_eq!(degrading, [Disturbance::Delay, Disturbance::Loss]);
    }

    #[test]
    fn every_disturbance_is_done_unless_left_out_and_in_one_order() {
        // What the world does to the machine where it depends on it, then
        // what is done to the machine itself.
        let everything = World {
            dials: true,
            aired: true,
            leases: true,
            resolves: true,
            ways_out: true,
            wired: true,
        };
        assert_eq!(
            Disturbance::chosen(&[], everything),
            [
                Disturbance::Delay,
                Disturbance::Loss,
                Disturbance::Cables,
                Disturbance::Provider,
                Disturbance::Air,
                Disturbance::Uplink,
                Disturbance::Dhcp,
                Disturbance::Dns,
                Disturbance::Disk,
                Disturbance::Reset,
                Disturbance::Reboot
            ]
        );
        assert_eq!(
            Disturbance::chosen(
                &[
                    LeftOut::Reset,
                    LeftOut::Dhcp,
                    LeftOut::Air,
                    LeftOut::Uplink,
                    LeftOut::Delay,
                    LeftOut::Loss
                ],
                everything
            ),
            [
                Disturbance::Cables,
                Disturbance::Provider,
                Disturbance::Dns,
                Disturbance::Disk,
                Disturbance::Reboot
            ]
        );
        assert_eq!(
            Disturbance::chosen(&[LeftOut::Disturbing, LeftOut::Reset], everything),
            []
        );
        // A machine that depends on nothing of the world's has only what is
        // done to it; one that dials and is told nothing else, the provider.
        assert_eq!(
            Disturbance::chosen(&[LeftOut::Reboot, LeftOut::Cables], World::default()),
            [Disturbance::Disk, Disturbance::Reset]
        );
        assert_eq!(
            Disturbance::chosen(
                &[
                    LeftOut::Cables,
                    LeftOut::Disk,
                    LeftOut::Reset,
                    LeftOut::Reboot
                ],
                World {
                    dials: true,
                    ..World::default()
                }
            ),
            [Disturbance::Provider]
        );
        // And one that joins a WLAN, its access points.
        assert_eq!(
            Disturbance::chosen(
                &[
                    LeftOut::Cables,
                    LeftOut::Disk,
                    LeftOut::Reset,
                    LeftOut::Reboot
                ],
                World {
                    aired: true,
                    ..World::default()
                }
            ),
            [Disturbance::Air]
        );
        // And one that goes out by several ways (Q-272), its first failed.
        assert_eq!(
            Disturbance::chosen(
                &[
                    LeftOut::Cables,
                    LeftOut::Disk,
                    LeftOut::Reset,
                    LeftOut::Reboot
                ],
                World {
                    ways_out: true,
                    ..World::default()
                }
            ),
            [Disturbance::Uplink]
        );
    }

    #[test]
    fn a_machine_on_a_wire_has_its_segments_delayed_and_lossy() {
        // Requirement: M3.175, delay and loss wherever the machine is on a
        // segment. Technique: decision table over the world; oracle: the
        // brief's "every segment the machine is on", its WLANs' air apart
        // (M3.187).
        // One on a wire, its segment delayed and lossy.
        assert_eq!(
            Disturbance::chosen(
                &[
                    LeftOut::Cables,
                    LeftOut::Disk,
                    LeftOut::Reset,
                    LeftOut::Reboot
                ],
                World {
                    wired: true,
                    ..World::default()
                }
            ),
            [Disturbance::Delay, Disturbance::Loss]
        );
        // One on a WLAN alone: its access point is taken off the air, but
        // the air runs through no switch, so neither delay nor loss applies
        // -- and what both say names the wired segments alone.
        assert_eq!(
            Disturbance::chosen(
                &[
                    LeftOut::Cables,
                    LeftOut::Disk,
                    LeftOut::Reset,
                    LeftOut::Reboot
                ],
                World {
                    aired: true,
                    ..World::default()
                }
            ),
            [Disturbance::Air]
        );
        for what in [Disturbance::Delay, Disturbance::Loss] {
            assert!(what.step().contains(" on its wired segments, "), "{what:?}");
            let impairment = what.impairment().expect("a degraded link");
            assert!(
                impairment
                    .to_string()
                    .starts_with("every wired segment's frames "),
                "{impairment}"
            );
        }
    }

    #[test]
    fn what_did_not_hold_again_is_named_with_where_it_was_written_and_what_was_done() {
        let came = [
            Disturbed {
                what: Disturbance::Cables,
                lost: Vec::new(),
                meanwhile: Vec::new(),
                beyond: Vec::new(),
                took: None,
            },
            Disturbed {
                what: Disturbance::Reset,
                lost: vec![(
                    "services:resolver/office".to_owned(),
                    "networks.role:41".to_owned(),
                )],
                meanwhile: Vec::new(),
                beyond: Vec::new(),
                took: None,
            },
            Disturbed {
                what: Disturbance::Uplink,
                lost: Vec::new(),
                meanwhile: Vec::new(),
                beyond: Vec::new(),
                took: Some("out by lte in 2.1 s, back by fibre in 1.0 s".to_owned()),
            },
        ];
        let mut expected = Summary::new("Disturbing FAILED");
        expected
            .row(["Image", "gw.qcow2"])
            .row([
                "every cable pulled out and plugged back",
                "every claim held again",
            ])
            .row(["its reset button pressed", "1 did not hold again"])
            .row([
                "its first way out gone and back",
                "out by lte in 2.1 s, back by fibre in 1.0 s; every claim held again",
            ])
            .section("Not held again")
            .row([
                "services:resolver/office",
                "networks.role:41",
                "its reset button pressed",
            ]);
        assert_eq!(summary("gw.qcow2", &came), expected);
        assert!(!came[1].recovered());

        let mut whole = Summary::new("Disturbing passed");
        whole.row(["Image", "gw.qcow2"]).row([
            "every cable pulled out and plugged back",
            "every claim held again",
        ]);
        assert_eq!(summary("gw.qcow2", &came[..1]), whole);
    }

    #[test]
    fn a_degraded_link_fails_what_did_not_hold_meanwhile_and_says_what_cannot() {
        // Requirement: M3.175, every claim asked while the link is degraded;
        // one whose nature the link rules out said, never failed. Technique:
        // decision table over held / held meanwhile / beyond the link;
        // oracle: the brief's rule.
        let held: BTreeMap<String, String> = [
            ("ssh:closed/lan", "networks.role:4"),
            ("tests:fast", "tests.latency:3"),
            ("tests:page", "tests.http:9"),
        ]
        .into_iter()
        .map(|(id, origin)| (id.to_owned(), origin.to_owned()))
        .collect();
        let meanwhile: BTreeMap<String, String> = held
            .iter()
            .filter(|(id, _)| id.as_str() == "ssh:closed/lan")
            .map(|(id, origin)| (id.clone(), origin.clone()))
            .collect();
        let natural = BTreeMap::from([(
            "tests:fast".to_owned(),
            "a connection made within 5 ms".to_owned(),
        )]);
        let (lost, beyond) = super::judged(&held, &meanwhile, &natural);
        assert_eq!(lost, [("tests:page".to_owned(), "tests.http:9".to_owned())]);
        assert_eq!(
            beyond,
            [(
                "tests:fast".to_owned(),
                "tests.latency:3".to_owned(),
                "a connection made within 5 ms".to_owned()
            )]
        );
        // Held meanwhile, it is neither, whatever its nature.
        let (lost, beyond) = super::judged(&held, &held, &natural);
        assert!(lost.is_empty() && beyond.is_empty());
    }

    #[test]
    fn a_degraded_link_s_summary_says_what_it_did_what_held_meanwhile_and_what_cannot() {
        // Requirement: M3.175, what did not hold meanwhile fails, what
        // cannot is said apart, what the links did is said. Technique:
        // example-based test of a failed and a passed summary; oracle: the
        // summary docs/cli.md shows.
        let came = [
            Disturbed {
                what: Disturbance::Delay,
                lost: Vec::new(),
                meanwhile: Vec::new(),
                beyond: vec![(
                    "tests:fast".to_owned(),
                    "tests.latency:3".to_owned(),
                    "a connection made within 5 ms".to_owned(),
                )],
                took: Some("812 frames held 75 to 124 ms, 100 ms on average".to_owned()),
            },
            Disturbed {
                what: Disturbance::Loss,
                lost: vec![("tests:page".to_owned(), "tests.http:9".to_owned())],
                meanwhile: vec![("dns:resolves/lan".to_owned(), "networks.role:7".to_owned())],
                beyond: Vec::new(),
                took: Some("9 of 900 frames lost, 1.00 %".to_owned()),
            },
        ];
        assert!(came[0].recovered(), "what cannot hold fails nothing");
        assert!(!came[1].recovered());
        let delayed = "every wired segment's frames held 75 to 125 ms (ITU-T Y.1541 class 0)";
        let lossy = "every wired segment's frames lost at 1.00 % (3GPP TS 23.203 QCI 1)";
        let mut expected = Summary::new("Disturbing FAILED");
        expected
            .row(["Image", "gw.qcow2"])
            .row([
                delayed,
                "812 frames held 75 to 124 ms, 100 ms on average; every claim held meanwhile; 1 \
                 cannot on such a link; every claim held again",
            ])
            .row([
                lossy,
                "9 of 900 frames lost, 1.00 %; 1 did not hold meanwhile; 1 did not hold again",
            ])
            .section("Not held meanwhile")
            .row(["dns:resolves/lan", "networks.role:7", lossy])
            .section("Not held again")
            .row(["tests:page", "tests.http:9", lossy])
            .section("Not to hold on a degraded link")
            .row([
                "tests:fast",
                "tests.latency:3",
                "a connection made within 5 ms",
            ]);
        assert_eq!(summary("gw.qcow2", &came), expected);
        // What cannot hold is said even where everything passed.
        let mut passed = Summary::new("Disturbing passed");
        passed
            .row(["Image", "gw.qcow2"])
            .row([
                delayed,
                "812 frames held 75 to 124 ms, 100 ms on average; every claim held meanwhile; 1 \
                 cannot on such a link; every claim held again",
            ])
            .section("Not to hold on a degraded link")
            .row([
                "tests:fast",
                "tests.latency:3",
                "a connection made within 5 ms",
            ]);
        assert_eq!(summary("gw.qcow2", &came[..1]), passed);
    }

    /// A daemon on its line that says, at each line it is told, the next of
    /// what it was given to say -- as a machine's daemon answers a round --
    /// and remembers what it was told.
    struct Scripted {
        said: String,
        answers: std::collections::VecDeque<&'static str>,
        told: Vec<String>,
    }

    impl Scripted {
        fn saying(answers: &[&'static str]) -> Self {
            Self {
                said: "[ 1.0] booted\n".to_owned(),
                answers: answers.iter().copied().collect(),
                told: Vec::new(),
            }
        }
    }

    impl super::Asked for Scripted {
        fn said(&self) -> String {
            self.said.clone()
        }

        fn tell(&mut self, line: &str) -> anyhow::Result<()> {
            self.told.push(line.to_owned());
            self.said
                .push_str(self.answers.pop_front().unwrap_or_default());
            Ok(())
        }

        fn until(
            &mut self,
            waiting_for: &str,
            _: std::time::Duration,
            enough: &dyn Fn(&str) -> bool,
        ) -> anyhow::Result<String> {
            if enough(&self.said) {
                Ok(self.said.clone())
            } else {
                anyhow::bail!("{waiting_for}: not said")
            }
        }

        fn told(
            &mut self,
            line: &str,
            _: std::time::Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> anyhow::Result<String> {
            let from = self.said.len();
            self.tell(line)?;
            self.said[from..]
                .lines()
                .find(|line| answered(line))
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("{line}: not answered"))
        }
    }

    #[test]
    fn every_claim_is_asked_while_the_link_is_degraded_and_the_link_cleared_whatever_came() {
        // Requirement: M3.175 -- while a link is degraded, both machines'
        // rounds and the operator's tests are asked; a claim that held and
        // does not hold meanwhile is lost, one the link rules out is said
        // apart; the link is clear again afterwards, the round failed or
        // not. Technique: scenario with scripted daemons; oracle: the
        // brief's rule and the claims' kinds.
        use super::super::impairment::{Conditions, Impairment, Line};

        let held: BTreeMap<String, String> = [
            ("dns:asks/lan", "networks.role:4"),
            ("ssh:closed/lan", "networks.role:9"),
            ("tests:quick", "tests.latency:3"),
            ("tests:page", "tests.http:7"),
        ]
        .into_iter()
        .map(|(id, origin)| (id.to_owned(), origin.to_owned()))
        .collect();
        let claims = "tests:quick\tL4\ttests.latency:3\tlatency\tlan\tlan\ttcp/53\t100\n";
        let mut image = Scripted::saying(&["TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD elsewhere tests:quick [tests.latency:3]\n\
             TESTD elsewhere tests:page [tests.http:7]\n\
             TESTD summary 3\n"]);
        let mut prober = Scripted::saying(&[
            "TESTD probed failed ssh:closed/lan [networks.role:9]\tno answer\n\
             TESTD probed summary 1\n",
            "TESTD probed failed tests:quick [tests.latency:3]\ttook 210 ms\n",
            "TESTD probed ok tests:page [tests.http:7]\n",
        ]);
        let links = Conditions::default();
        let asking = super::Asking {
            image: &mut image,
            prober: Some(&mut prober),
            dialled: &[],
        };
        let (lost, beyond, took) =
            super::degraded(Impairment::DELAY, asking, (&links, claims), &held)
                .expect("asked meanwhile");
        assert_eq!(
            lost,
            [("ssh:closed/lan".to_owned(), "networks.role:9".to_owned())]
        );
        assert_eq!(beyond.len(), 1);
        assert_eq!(beyond[0].0, "tests:quick");
        assert!(
            beyond[0].2.starts_with("a connection made within 100 ms"),
            "{beyond:?}"
        );
        assert_eq!(took, "0 frames held 0 to 0 ms, 0 ms on average");
        assert_eq!(image.told, ["ask"]);
        assert_eq!(prober.told, ["ask", "ask tests:quick", "ask tests:page"]);
        // The link is clear again: a frame passes as it comes.
        let now = std::time::Instant::now();
        assert_eq!(links.departure(&mut Line::seeded(1), now), Some(now));

        // A round that does not end fails the disturbance, and the link is
        // cleared all the same.
        let mut silent = Scripted::saying(&[]);
        let asking = super::Asking {
            image: &mut silent,
            prober: None,
            dialled: &[],
        };
        let why =
            super::degraded(Impairment::LOSS, asking, (&links, ""), &held).expect_err("no round");
        assert_eq!(why.to_string(), "every claim answered meanwhile: not said");
        assert_eq!(links.departure(&mut Line::seeded(1), now), Some(now));

        // Asked again with no prober: what held of the image's round alone.
        let again = super::asked_again(
            "TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD failed ntp:synchronised [time.servers:2]\tno answer\n",
            None,
            &[],
        )
        .expect("asked again");
        assert_eq!(again.keys().collect::<Vec<_>>(), ["dns:asks/lan"]);
    }
}
