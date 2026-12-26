// SPDX-License-Identifier: Apache-2.0

//! The disturbed world (Q-148, Q-187): what is done to a machine once every
//! claim about it held -- every wired segment it is on delayed, and then lossy,
//! every claim of both machines asked while it is and again once it is
//! clear, beside each other (M3.175, M3.197), its cables pulled out and
//! plugged back, its
//! provider hanging up on a line gone dead, the access points of its WLANs
//! off the air, DHCP and the world's resolvers gone for a while, its
//! writable layer and each pool filled until a write is refused and emptied
//! again (Q-265), its reset button pressed, a clean reboot -- each
//! followed by a round of every claim on both machines, which has to hold
//! again as it held before. Every disturbance by default where the machine
//! depends on what it disturbs; an option leaves out one, or all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::Error;
use atomos_output::{Output, Summary};
use atomos_provider_simulator::Concentrator;
use atomos_test_world::answer::Speaker;
use atomos_test_world::endurance;

use super::failing_over;
use super::impairment::{Conditions, Impairment};
use super::plan::World;
use super::qemu::{self, Asked, Running};
use super::{DISTURBED, report};
use crate::command_line::arguments::LeftOut;

/// One thing done to a machine, in the order they are done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disturbance {
    /// The long run (Q-266): left alone for [`LIVED`] of the host's on the
    /// virtual clock, which a machine's own time races ahead on while it
    /// idles -- some eight hours of its own (measurement 0108), every short
    /// period of it run several times.
    Time,
    /// Every link of every wired segment it is on degraded by a profile
    /// (M3.175) -- each frame held a while, [`Impairment::DELAY`], or lost
    /// with a chance of one in a hundred, [`Impairment::LOSS`]: every claim
    /// asked meanwhile, and again once the link is clear.
    Degraded(Impairment),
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
    /// Another member of its cluster booted beside it gone for [`GONE`] --
    /// stopped where it is, its cards answering nothing -- every claim
    /// asked while it is, and back (decision 0148): a cluster of three
    /// keeps its quorum with two.
    Member,
}

impl Disturbance {
    /// Every disturbance, in the order they are done: what the world does to
    /// the machine before what is done to the machine itself, whose boot
    /// asks once more whether it came back from them.
    const ALL: [Self; 13] = [
        Self::Time,
        Self::Degraded(Impairment::DELAY),
        Self::Degraded(Impairment::LOSS),
        Self::Cables,
        Self::Provider,
        Self::Air,
        Self::Uplink,
        Self::Dhcp,
        Self::Dns,
        Self::Disk,
        Self::Member,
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

    /// Of `chosen`, those a run does, and those it leaves out: in a coverage
    /// run, `measuring`, each that starts the machine again -- the reset
    /// button, a reboot -- which ends every process without the exit its
    /// runtime writes its coverage at, and takes what was written with the
    /// memory it lies in (the coordinator's ruling of 2026-12-25): a
    /// coverage run measures the whole of what the claims ran, or nothing
    /// of a service. In any other run, none.
    pub(crate) fn measurable(chosen: Vec<Self>, measuring: bool) -> (Vec<Self>, Vec<Self>) {
        chosen
            .into_iter()
            .partition(|disturbance| !measuring || !disturbance.restarts())
    }

    /// Whether it starts the machine again.
    const fn restarts(self) -> bool {
        matches!(self, Self::Reset | Self::Reboot)
    }

    /// The word `--leave-out` names it by.
    pub(crate) fn word(self) -> &'static str {
        self.left_out_by().word().unwrap_or_default()
    }

    /// The one its `--leave-out` word names -- as a test's step names it
    /// (`disturb: <word>`, decision 0277 §3) -- where the word is one.
    pub(crate) fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|disturbance| disturbance.left_out_by().word() == Some(word))
    }

    /// Whether there is anything to do for it on a machine that depends on
    /// `world`.
    pub(crate) fn applies(self, world: World) -> bool {
        match self {
            // Only where its time races: on the real clock, an hour is an
            // hour, and nothing of a year in it.
            Self::Time => qemu::Clock::under_test() == qemu::Clock::Virtual,
            Self::Cables | Self::Disk | Self::Reset | Self::Reboot => true,
            // Only where it is on a wire: a machine of no wire has no link
            // to degrade, and a WLAN's air runs through no switch (M3.187).
            Self::Degraded(_) => world.wired,
            Self::Provider => world.dials,
            Self::Air => world.aired,
            Self::Uplink => world.ways_out,
            Self::Dhcp => world.leases,
            Self::Dns => world.resolves,
            Self::Member => world.member,
        }
    }

    /// The word that leaves it out.
    fn left_out_by(self) -> LeftOut {
        match self {
            Self::Time => LeftOut::Time,
            Self::Degraded(Impairment::Delay { .. }) => LeftOut::Delay,
            Self::Degraded(Impairment::Loss { .. }) => LeftOut::Loss,
            Self::Cables => LeftOut::Cables,
            Self::Provider => LeftOut::Provider,
            Self::Air => LeftOut::Air,
            Self::Uplink => LeftOut::Uplink,
            Self::Dhcp => LeftOut::Dhcp,
            Self::Dns => LeftOut::Dns,
            Self::Disk => LeftOut::Disk,
            Self::Reset => LeftOut::Reset,
            Self::Reboot => LeftOut::Reboot,
            Self::Member => LeftOut::Member,
        }
    }

    /// Its step, as the route names it.
    fn step(self) -> &'static str {
        match self {
            Self::Time => "Leave it some eight hours of its own, and ask every claim again",
            Self::Degraded(Impairment::Delay { .. }) => {
                "Delay every frame on its wired segments, ask every claim meanwhile, clear the \
                 delay, and ask every claim again"
            }
            Self::Degraded(Impairment::Loss { .. }) => {
                "Lose a frame in a hundred on its wired segments, ask every claim meanwhile, clear \
                 the loss, and ask every claim again"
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
            Self::Member => {
                "Stop another member of its cluster where it is for a minute, and ask every claim \
                 again"
            }
        }
    }

    /// What was done, as the summary says it.
    fn done(self) -> String {
        match self {
            Self::Degraded(impairment) => impairment.to_string(),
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
            Self::Member => "a member of its cluster gone".to_owned(),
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

/// How long the machine's daemon is given to say it samples its
/// resources, and to judge each by its slope once told the long run is
/// over (roadmap M0.138): a few hundred series of a few hundred samples,
/// on a processor emulated on the virtual clock.
const JUDGED: Duration = Duration::from_mins(5);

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

/// How long a member of the cluster stays gone before every claim is asked
/// again: longer than etcd's election and the API server's notice that a
/// member does not answer (a few seconds each), and than the kubelet's
/// lease of the node gone (forty seconds), so that what is asked is the
/// cluster that lost one, settled.
const GONE: Duration = Duration::from_mins(1);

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
    /// Of a degraded link: what did not hold while it was degraded. None for
    /// any other disturbance, which is asked after it alone.
    meanwhile: Option<Meanwhile>,
    /// What was measured of it, where something was: how long the machine
    /// took to go out by the next way out, and by the first again; what the
    /// degraded link did to the frames it was handed; or, of the disk, each
    /// place filled.
    took: Option<String>,
    /// What both machines said while it held, where they were asked then,
    /// and in the round after it: each claim's answer again, which the
    /// run's record reads.
    said: String,
    /// Of the long run: its resources judged by their slope.
    endured: Option<Endurance>,
}

/// The long run's resources, each judged by its slope (roadmap M0.138).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Endurance {
    /// How many of its judgements came to each verdict, as the daemon
    /// counted them.
    counted: endurance::Summary,
    /// What did not show that the machine lasts, each by the resource and
    /// whose, and why.
    unproven: Vec<(String, String)>,
}

impl Endurance {
    /// What the daemon said of its resources, `endured`, and its summary:
    /// every judgement it counted read, or the lines lost said too.
    fn of(endured: &[endurance::Endured], summary: endurance::Summary) -> Self {
        let mut unproven = endurance::unproven(endured);
        let said = summary.total();
        if said != Some(endured.len()) {
            let said =
                said.map_or_else(|| "more than can be counted".to_owned(), |n| n.to_string());
            unproven.push((
                "its judgements".to_owned(),
                format!(
                    "{said} said, {} read: the console lost the rest",
                    endured.len()
                ),
            ));
        }
        Self {
            counted: summary,
            unproven,
        }
    }
}

impl Disturbed {
    /// Whether every claim held meanwhile, where it was asked, and again.
    pub(crate) fn recovered(&self) -> bool {
        self.lost.is_empty()
            && self
                .meanwhile
                .as_ref()
                .is_none_or(|meanwhile| meanwhile.lost.is_empty())
            && self
                .endured
                .as_ref()
                .is_none_or(|endured| endured.unproven.is_empty())
    }

    /// The `--leave-out` word of what was done, which the record names the
    /// phase after it by.
    pub(crate) fn word(&self) -> &'static str {
        self.what.left_out_by().word().unwrap_or_default()
    }

    /// The ids of the claims that did not hold again, or meanwhile where
    /// they were asked while it held -- but for those excused by their
    /// nature.
    pub(crate) fn lost_ids(&self) -> std::collections::BTreeSet<String> {
        self.lost
            .iter()
            .chain(self.meanwhile.iter().flat_map(|meanwhile| &meanwhile.lost))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// What both machines said in the round after it, and while it held
    /// where it was asked then.
    pub(crate) fn said(&self) -> &str {
        &self.said
    }
}

/// What came of every claim asked while a link was degraded.
#[derive(Debug)]
pub(crate) struct Meanwhile {
    /// The claims that held before and not while the link was degraded, each
    /// with where it was written.
    lost: Vec<(String, String)>,
    /// And those of them that cannot hold while it is by their nature, each
    /// with where it was written and why
    /// ([`super::impairment::beyond_the_link`]): said, never failed.
    beyond: Vec<(String, String, String)>,
}

/// What held in the first round: what a disturbance's rounds hold the
/// machine to.
#[derive(Debug)]
pub(crate) struct Held {
    /// Every claim that held, by its id, with where it was written: the
    /// image's daemon's and the prober's.
    every: BTreeMap<String, String>,
    /// The operator's tests the prober asks once each, by their ids: asked
    /// of it while the image's daemon is still answering its round.
    tests: Vec<String>,
    /// The attacks among the image's claims, by their ids: what a round on
    /// the daemon's line does not ask (decision 0152).
    attacks: BTreeSet<String>,
}

impl Held {
    /// What held of `image`'s first round -- what its daemon said -- and of
    /// the prober's, `probed`, with the attacks among the image's claims,
    /// `claims`.
    pub(crate) fn of(image: &str, probed: &str, claims: &str) -> Self {
        let mut every = report::held(image, Speaker::Machine);
        every.extend(report::held(probed, Speaker::Prober));
        Self {
            every,
            tests: report::left_to_the_prober(image),
            attacks: report::attacks(claims),
        }
    }

    /// The claims either machine said held in `said`, the round after a
    /// disturbance -- and each attack that held before which the image's
    /// daemon said there is the attack round's: a round on its line makes
    /// no attack, and leaves none it made at the start lost (decision
    /// 0152). An attack said elsewhere for any other reason, and any other
    /// claim said so for this one, is not held again.
    fn again(&self, said: &str) -> BTreeMap<String, String> {
        let mut again = held_in(said);
        for id in report::left_to_the_attack_round(said) {
            if let Some(origin) = self.every.get(&id).filter(|_| self.attacks.contains(&id)) {
                again.insert(id, origin.clone());
            }
        }
        again
    }
}

impl Held {
    /// What held of the claims derived from the configuration -- the
    /// operator's own tests left out -- of `image`'s first round and the
    /// prober's, `probed`: what a test's step asks to hold again after an
    /// act (decision 0277 §3, F2 (b)). As [`Held::of`] reads them: of the
    /// prober's lines only what it probed of the image, never what its own
    /// daemon said of the prober itself, which no round of the image's
    /// asks again. The attacks among the image's `claims` held as
    /// [`Held::of`] holds them: a round on the daemon's line leaves none lost.
    pub(crate) fn derived(image: &str, probed: &str, claims: &str) -> Self {
        let Self {
            mut every, attacks, ..
        } = Self::of(image, probed, claims);
        every.retain(|id, _| !report::operators(id));
        Self {
            every,
            tests: Vec::new(),
            attacks,
        }
    }
}

/// How long a machine is given to settle after a test's act: every derived
/// claim that held before it asked again, round after round, until each
/// holds again (decision 0277 §3, F2 (b)).
pub(crate) const SETTLING: Duration = Duration::from_mins(5);

/// The first round of a settling after a test's act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstRound {
    /// A round after a disturbance: waited for [`RECOVERING`], and within
    /// the settling's time.
    Again,
    /// The machines' first round of the boot -- a world held to the main
    /// world's record asked none as it started --: waited for a first
    /// round's time ([`super::PROBING`]), as the main world's is, and the
    /// settling's time begins where it ends (decision 0277 §3, by the
    /// coordinator's ruling of 2026-12-26).
    OfTheBoot,
}

/// Every claim of `held` asked of both machines again -- the image's and
/// the prober, where there is one, across the networks `dialled` -- round
/// after round, until each holds again or `within` is over: each round as
/// long as the machines take to answer it, the daemons' own settling within
/// it, the first as `first` says and every later one waited for
/// [`RECOVERING`]. Those that did not hold in the last round, each with
/// where it was written; none where the machine settled.
///
/// # Errors
///
/// A machine that does not answer a round in time.
pub(crate) fn settled(
    machines: (&mut dyn Asked, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    held: &Held,
    timing: (FirstRound, Duration),
) -> Result<Vec<(String, String)>, Error> {
    let origin = std::time::Instant::now();
    settled_by(machines, dialled, held, timing, &mut || origin.elapsed())
}

/// [`settled`], its time read by `now`: how long since an origin of its
/// own.
fn settled_by(
    (image, mut prober): (&mut dyn Asked, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    held: &Held,
    (first, within): (FirstRound, Duration),
    now: &mut dyn FnMut() -> Duration,
) -> Result<Vec<(String, String)>, Error> {
    let mut started = now();
    let mut round = Some(first);
    loop {
        let boot = round.take() == Some(FirstRound::OfTheBoot);
        let patience = if boot { super::PROBING } else { RECOVERING };
        let again = asked_beside(
            &mut *image,
            prober
                .as_mut()
                .map(|prober| &mut **prober as &mut dyn Asked),
            (dialled, &held.tests),
            ("again", patience),
        )?;
        let at = now();
        if boot {
            started = at;
        }
        let lost = lost(held, &again);
        if lost.is_empty() || at.saturating_sub(started) >= within {
            return Ok(lost);
        }
    }
}

/// The claims either machine said held in `said`, each with where it was
/// written.
fn held_in(said: &str) -> BTreeMap<String, String> {
    let mut held = report::held(said, Speaker::Machine);
    held.extend(report::held(said, Speaker::Prober));
    held
}

/// The claims of `held` -- each that held before, with where it was
/// written -- that neither machine said held again in `said`, the round
/// after a disturbance ([`Held::again`]).
fn lost(held: &Held, said: &str) -> Vec<(String, String)> {
    let again = held.again(said);
    held.every
        .iter()
        .filter(|(id, _)| !again.contains_key(*id))
        .map(|(id, origin)| (id.clone(), origin.clone()))
        .collect()
}

/// The record's entries of the rounds after each of `disturbed`, about
/// `subject`: each claim that held in the first round, `first`, held again
/// or not.
pub(crate) fn after_each(
    disturbed: &[Disturbed],
    subject: &super::record::Subject,
    first: &[super::record::Entry],
) -> Vec<super::record::Entry> {
    disturbed
        .iter()
        .flat_map(|done| subject.after(done.word(), first, (&done.lost_ids(), done.said())))
        .collect()
}

/// What a disturbance does to the machine besides asking its daemon and
/// pulling its cables ([`failing_over::Wire`]): its reset button pressed,
/// and a reboot it asks for made to start it again in place -- what its
/// hypervisor does to one under QEMU, and a test's scripted machine keeps.
pub(crate) trait Hypervised: failing_over::Wire {
    /// Press its reset button: started again at once, nothing shut down.
    ///
    /// # Errors
    ///
    /// When it cannot be.
    fn reset(&mut self) -> Result<(), Error>;

    /// Have a reboot it asks for start it again in place, or end it.
    ///
    /// # Errors
    ///
    /// When it cannot be told.
    fn reboots_in_place(&mut self, in_place: bool) -> Result<(), Error>;
}

/// The machines as they run, how many cards the image has, and the
/// providers it dials, each with the network it is in front of.
pub(crate) struct Machines<'a> {
    pub(crate) image: &'a mut dyn Hypervised,
    pub(crate) cards: usize,
    pub(crate) prober: Option<&'a mut dyn Asked>,
    pub(crate) dialled: &'a [(&'a str, &'a Concentrator)],
    /// A member of its cluster booted beside it, where one is, which is
    /// taken away a while.
    pub(crate) member: Option<&'a Running>,
    /// What is failed of several ways out, where it has them (Q-272).
    pub(crate) failover: Option<super::plan::Failover>,
    /// The links of every wired segment the image is on, which a delay or a loss
    /// degrades.
    pub(crate) links: &'a Conditions,
    /// The image's claims, as the claims file says them: what a degraded
    /// link lets hold is read from their kinds.
    pub(crate) claims: &'a str,
}

/// The machines of a test's world, as its steps ask and disturb them
/// (decision 0277 §3).
impl super::steps::Pair for Machines<'_> {
    fn lines(&mut self) -> super::steps::Lines<'_> {
        super::steps::Lines {
            image: &mut *self.image,
            prober: probing(&mut self.prober),
            dialled: self.dialled,
        }
    }

    /// Whether every claim held again in the round after it -- what held
    /// while a link was degraded aside: a test's step asks only that the
    /// machine came back.
    fn disturbed(&mut self, what: Disturbance, held: &Held) -> Result<bool, Error> {
        once(what, self, held).map(|done| done.lost.is_empty())
    }
}

/// Do each of `chosen` to the machine, one after the other, each followed by
/// its round: what held in the first round, `held`, has to hold again.
///
/// # Errors
///
/// A machine that cannot be disturbed or that does not answer again in time.
pub(crate) fn disturbed(
    output: &Output,
    display: &str,
    machines: &mut Machines<'_>,
    held: &Held,
    chosen: &[Disturbance],
) -> Result<Vec<Disturbed>, Error> {
    let route = output.route_timed(format!("Disturb {display}"), DISTURBED);
    let steps: Vec<usize> = chosen.iter().map(|what| route.add(what.step())).collect();
    route.plan();
    let mut out = Vec::with_capacity(chosen.len());
    for (what, step) in chosen.iter().zip(steps) {
        out.push(route.run(step, || once(*what, machines, held))?);
    }
    Ok(out)
}

/// The long run: `image` left to itself for `how_long` -- [`LIVED`] -- its
/// resources sampled meanwhile by its daemon and judged by their slope once
/// it is over (roadmap M0.138), and then asked every claim again -- the
/// world keeping its clock all along, as the prober keeps the machine's
/// time on the virtual clock (decision 0132).
///
/// # Errors
///
/// The daemon did not sample, or did not judge what it sampled in time.
fn lived(image: &mut dyn Asked, how_long: Duration) -> Result<Endurance, Error> {
    let begun = image.told("sample", JUDGED, &|line| line.contains("TESTD sampling"))?;
    if !begun.contains("TESTD sampling every ") {
        anyhow::bail!("the machine's resources are not sampled: {begun}");
    }
    image.pause(how_long);
    let from = image.said()?.len();
    image.tell("endured")?;
    let judged = |said: &str| said.get(from..).and_then(endurance::read);
    let said = image.until("each resource judged by its slope", JUDGED, &|said| {
        judged(said).is_some()
    })?;
    let (endured, summary) =
        judged(&said).ok_or_else(|| anyhow::anyhow!("the daemon's judgements were not said"))?;
    image.tell("ask")?;
    Ok(Endurance::of(&endured, summary))
}

/// Another member of its cluster, `member`, stopped where it is and gone
/// [`GONE`] as `image` counts it, every claim asked after: brought back once
/// they were answered ([`once`]).
fn member_stopped(member: Option<&Running>, image: &mut dyn Asked) -> Result<(), Error> {
    let member =
        member.ok_or_else(|| anyhow::anyhow!("no member of its cluster is booted beside it"))?;
    member.paused(true)?;
    image.pause(GONE);
    Ok(())
}

/// The member [`member_stopped`] stopped, for `what` stopped it, going on
/// where it was -- and `image` asked to say its cluster's quorum is whole
/// again ([`whole_again`]) before anything else is done to it.
fn member_back(
    what: Disturbance,
    member: Option<&Running>,
    image: &mut dyn Asked,
) -> Result<(), Error> {
    match (what, member) {
        (Disturbance::Member, Some(member)) => {
            member.paused(false).and_then(|()| whole_again(image))
        }
        _ => Ok(()),
    }
}

/// How long `image`'s daemon is given to say its cluster's quorum is whole
/// again: as long as it waits for it at most, and half a minute for its
/// line.
const WHOLE_AGAIN: Duration =
    atomos_test_world::answer::VOTER_WAITED.saturating_add(Duration::from_secs(30));

/// `image`'s daemon asked whether the other voters of its cluster keep the
/// quorum without it (`quorum`, decision 0148, amended 2026-12-26): once a
/// member that was stopped goes on, its voter is healthy again before the
/// next disturbance takes this one's -- a reboot, which stops k3s, with
/// the founder not yet back would leave one voter of three (the cluster's
/// QEMU run of 2026-12-26, its founder's k3s exiting as its leader election
/// was lost).
///
/// # Errors
///
/// Where the daemon says it is not, or says nothing in time.
fn whole_again(image: &mut dyn Asked) -> Result<(), Error> {
    let answer = image.told("quorum", WHOLE_AGAIN, &|line| {
        report::done(line, "quorum", "whole").is_some()
    })?;
    match report::done(&answer, "quorum", "whole") {
        Some(Err(why)) => {
            anyhow::bail!("its cluster's quorum was not whole again once the member went on: {why}")
        }
        _ => Ok(()),
    }
}

/// One disturbance, and the rounds after it -- what both machines said in
/// them, a degraded link's rounds first, which the run's record reads.
fn once(what: Disturbance, machines: &mut Machines<'_>, held: &Held) -> Result<Disturbed, Error> {
    let image = &mut *machines.image;
    let from = image.said()?.len();
    // Where each session is now, which one dialled again after the
    // disturbance is not.
    let before: Vec<_> = machines
        .dialled
        .iter()
        .map(|(_, provider)| provider.machine_at())
        .collect();
    let mut took = None;
    let mut endured = None;
    match what {
        // A degraded link: every claim of both machines asked while it is,
        // and again once it is clear.
        Disturbance::Degraded(impairment) => {
            let (links, claims, dialled) = (machines.links, machines.claims, machines.dialled);
            return degraded(
                impairment,
                (image, probing(&mut machines.prober)),
                dialled,
                (links, claims),
                held,
            )
            .map(|came| came.of(what));
        }
        Disturbance::Time => endured = Some(lived(image, LIVED)?),
        Disturbance::Uplink => {
            took = Some(failing_over::failed_over(
                image,
                machines.failover.as_ref(),
                &held.every,
            )?);
        }
        Disturbance::Cables => failing_over::unplugged(image, machines.cards)?,
        Disturbance::Provider => {
            hung_up(image, machines.dialled);
            image.tell("ask")?;
        }
        Disturbance::Air => {
            aired(image, false)?;
            image.pause(SILENT);
            aired(image, true)?;
            image.tell("ask")?;
        }
        Disturbance::Dhcp | Disturbance::Dns => {
            served_away(what, probing(&mut machines.prober))?;
            image.tell("ask")?;
        }
        Disturbance::Disk => {
            took = Some(filled(image, from, &held.every)?);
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
        Disturbance::Member => {
            member_stopped(machines.member, image)?;
            image.tell("ask")?;
        }
    }
    told_early(
        what,
        (image, probing(&mut machines.prober)),
        machines.dialled,
        &before,
    )?;
    // Its round: asked for after the cables, and the first round of a boot
    // after a reset or a reboot -- each ending in its summary.
    let said = image.until("every claim answered again", RECOVERING, &|said| {
        said.get(from..)
            .is_some_and(|since| report::summed_up(since, "TESTD "))
    })?;
    if what != Disturbance::Cables {
        image.reboots_in_place(false)?;
    }
    member_back(what, machines.member, image)?;
    let round = said.get(from..).unwrap_or_default();
    let again = asked_again(
        round,
        (image, probing(&mut machines.prober)),
        (machines.dialled, machines.claims),
    )?;
    Ok(Disturbed {
        what,
        lost: lost(held, &again),
        meanwhile: None,
        took,
        said: again,
        endured,
    })
}

/// The prober, where there is one, as a round asks it: borrowed for the
/// round alone.
fn probing<'m>(prober: &'m mut Option<&mut dyn Asked>) -> Option<&'m mut dyn Asked> {
    prober.as_deref_mut().map(|prober| prober as &mut dyn Asked)
}

/// What both machines said of a round after a disturbance: the image's
/// `round` -- what it said of it, to its summary -- and the prober's round
/// after it, asked now, with the operator's own tests the prober asks, once
/// each again; and then each lease's name the prober's client keeps, of the
/// image's `claims`, asked of the image after it reloaded its resolver
/// ([`super::reloading::checked`]): after a reset its leases may be gone,
/// and the prober's round has its client ask anew first.
fn asked_again(
    round: &str,
    (image, prober): (&mut dyn Asked, Option<&mut dyn Asked>),
    (dialled, claims): (&[(&str, &Concentrator)], &str),
) -> Result<String, Error> {
    let mut said = round.to_owned();
    said.push_str(&asked_across(
        prober,
        dialled,
        &report::left_to_the_prober(round),
        ("again", RECOVERING),
    )?);
    super::reloading::checked(image, claims, said)
}

/// What the prober said of its round, asked now across the machine's
/// networks -- once it is told where the machine is on each it dials -- and
/// of the operator's `tests` it asks, once each: nothing where there is no
/// prober. `when` the round is, as a wait that ends without it says --
/// `meanwhile` or `again` -- and how long it is waited for, `patience`.
fn asked_across(
    prober: Option<&mut dyn Asked>,
    dialled: &[(&str, &Concentrator)],
    tests: &[String],
    (when, patience): (&str, Duration),
) -> Result<String, Error> {
    let Some(prober) = prober else {
        return Ok(String::new());
    };
    told_where(prober, dialled)?;
    let from = prober.said()?.len();
    prober.tell("ask")?;
    let said = prober.until(&format!("the prober's round {when}"), patience, &|said| {
        said.get(from..)
            .is_some_and(|since| report::summed_up(since, "TESTD probed "))
    })?;
    let mut round = said.get(from..).unwrap_or_default().to_owned();
    for id in tests {
        let line = prober.told(&format!("ask {id}"), A_TEST, &|line| {
            report::answered(line, Speaker::Prober).is_some_and(|claim| claim.id == *id)
        })?;
        round.push_str(&line);
        round.push('\n');
    }
    Ok(round)
}

/// What came of a degraded link: what did not hold while it was degraded,
/// what did not hold again once it was clear, what the links did to the
/// frames they were handed, and what both machines said meanwhile and
/// again.
#[derive(Debug)]
struct Degraded {
    meanwhile: Meanwhile,
    lost: Vec<(String, String)>,
    counted: String,
    said: String,
}

impl Degraded {
    /// What came of `what`, the disturbance that degraded the link.
    fn of(self, what: Disturbance) -> Disturbed {
        Disturbed {
            what,
            lost: self.lost,
            meanwhile: Some(self.meanwhile),
            took: Some(self.counted),
            said: self.said,
            endured: None,
        }
    }
}

/// Every segment the image is on degraded by `impairment`, every claim of
/// both `machines` -- the image's and the prober, where there is one --
/// asked meanwhile, the links cleared whether the round ended or not, and
/// every claim asked again.
fn degraded(
    impairment: Impairment,
    machines: (&mut dyn Asked, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    (links, claims): (&Conditions, &str),
    held: &Held,
) -> Result<Degraded, Error> {
    let (image, mut prober) = machines;
    links.impose(impairment);
    let meanwhile = asked_beside(
        image,
        prober
            .as_mut()
            .map(|prober| &mut **prober as &mut dyn Asked),
        (dialled, &held.tests),
        ("meanwhile", RECOVERING),
    );
    let counted = links.clear();
    let mut said = meanwhile?;
    let (failed, beyond) = judged(
        &held.every,
        &held.again(&said),
        &super::impairment::beyond_the_link(claims, impairment),
    );
    let again = asked_beside(image, prober, (dialled, &held.tests), ("again", RECOVERING))?;
    let lost = lost(held, &again);
    said.push_str(&again);
    Ok(Degraded {
        meanwhile: Meanwhile {
            lost: failed,
            beyond,
        },
        lost,
        counted: counted.said(impairment),
        said,
    })
}

/// Every claim of both machines asked beside each other, as the first round
/// asks them: the image told on its line, and while its daemon answers what
/// it reads of the machine itself, the prober's round and the operator's
/// `tests` it asks; then the image's round, to its summary. What both said,
/// the image's round first. `when` the round is -- `meanwhile` or `again`
/// -- and how long each machine's round is waited for, `patience`.
fn asked_beside(
    image: &mut dyn Asked,
    prober: Option<&mut dyn Asked>,
    (dialled, tests): (&[(&str, &Concentrator)], &[String]),
    (when, patience): (&str, Duration),
) -> Result<String, Error> {
    let from = image.said()?.len();
    image.tell("ask")?;
    let across = asked_across(prober, dialled, tests, (when, patience))?;
    let said = image.until(&format!("every claim answered {when}"), patience, &|said| {
        said.get(from..)
            .is_some_and(|since| report::summed_up(since, "TESTD "))
    })?;
    let mut both = said.get(from..).unwrap_or_default().to_owned();
    both.push_str(&across);
    Ok(both)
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

/// Each place the machine writes to filled and emptied by its daemon
/// (Q-265) -- what it said since `from` of each, as the summary says it ([`each_filled`]), of
/// every pool whose room claim held before.
fn filled(
    image: &mut dyn Asked,
    from: usize,
    held: &BTreeMap<String, String>,
) -> Result<String, Error> {
    let line = image.told("full", FILLED, &|line| line.contains("TESTD full done"))?;
    let said = image.said()?;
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
fn each_filled(since: &str, pools: &[&str]) -> Result<String, Error> {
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

/// The world's DHCP taken away by `prober` for longer than a lease, or its
/// resolvers for a while, as `what` says, and given back.
fn served_away(what: Disturbance, prober: Option<&mut dyn Asked>) -> Result<(), Error> {
    let (service, gone) = match what {
        Disturbance::Dhcp => ("dhcp", LEASELESS),
        _ => ("dns", UNANSWERED),
    };
    let prober =
        prober.ok_or_else(|| anyhow::anyhow!("no prober serves the world it would take away"))?;
    served(prober, "gone", service)?;
    prober.pause(gone);
    served(prober, "back", service)
}

/// What the prober serves of the world taken away, or given back: `word`
/// is `gone` or `back`, `service` `dhcp` or `dns`.
fn served(prober: &mut dyn Asked, word: &str, service: &str) -> Result<(), Error> {
    let told = format!("TESTD probed {word} {service}");
    let line = prober.told(&format!("{word} {service}"), A_TEST, &|line| {
        line.contains(&told)
    })?;
    if let Some((_, why)) = line.split_once('\t') {
        anyhow::bail!("the prober could not do {word} {service}: {why}");
    }
    Ok(())
}

/// The access points the machine's own daemon stands for taken off the air,
/// or put back on it.
fn aired(image: &mut dyn Asked, on: bool) -> Result<(), Error> {
    let word = if on { "on" } else { "off" };
    let told = format!("TESTD air {word}");
    // Where the console has it, after the journal's stamp: the whole of it,
    // or with why after a tab.
    let after = |line: &str| {
        line.split_once(&told)
            .map(|(_, after)| after.to_owned())
            .filter(|after| after.is_empty() || after.starts_with('\t'))
    };
    let line = image.told(&format!("air {word}"), A_TEST, &|line| {
        after(line).is_some()
    })?;
    if let Some(why) = after(&line)
        .as_deref()
        .and_then(|after| after.strip_prefix('\t'))
    {
        anyhow::bail!("its access points could not be put {word} the air: {why}");
    }
    Ok(())
}

/// Every provider `image` dials hung up, its line dead a while -- the
/// machine left [`DEAD`] -- and back, until the machine has dialled again:
/// its round once it has, as a session that takes the round's whole
/// settling to come up would have its claims asked before it.
fn hung_up(image: &mut dyn Asked, dialled: &[(&str, &Concentrator)]) {
    for (_, provider) in dialled {
        provider.hang_up();
        provider.go_silent();
    }
    image.pause(DEAD);
    for (_, provider) in dialled {
        provider.speak_again();
    }
    let started = std::time::Instant::now();
    while dialled
        .iter()
        .any(|(_, provider)| provider.machine_at().is_none())
        && started.elapsed() < RECOVERING
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of each concentrator's session; the event would be the concentrator's \
                      word that a session came up, a condition variable beside its state"
        )]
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
    (image, prober): (&mut dyn Asked, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    before: &[Option<std::net::Ipv4Addr>],
) -> Result<(), Error> {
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
            .until("its sessions dialed again", RECOVERING, &up_again)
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
fn told_where(prober: &mut dyn Asked, dialled: &[(&str, &Concentrator)]) -> Result<(), Error> {
    for (network, provider) in dialled {
        let started = std::time::Instant::now();
        let at = loop {
            match provider.machine_at() {
                Some(at) => break Some(at),
                None if started.elapsed() < A_TEST => {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "debt (ci/polls.tsv): a poll of the concentrator's session; the event would be its \
                                  word that the session came up, a condition variable beside its \
                                  state"
                    )]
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
        if let Some(endured) = &done.endured {
            let counted = endured.counted;
            came.push(format!(
                "{} resources last thirty days by their slope, {} exhaust, {} lived too short to \
                 judge",
                counted.lasting, counted.exhausting, counted.unjudged
            ));
        }
        if let Some(meanwhile) = &done.meanwhile {
            came.push(if meanwhile.lost.is_empty() {
                "every claim held meanwhile".to_owned()
            } else {
                format!("{} did not hold meanwhile", meanwhile.lost.len())
            });
            if !meanwhile.beyond.is_empty() {
                came.push(format!("{} cannot on such a link", meanwhile.beyond.len()));
            }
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
            .flat_map(|meanwhile| &meanwhile.lost)
            .map(|(id, origin)| [id.clone(), origin.clone(), done.what.done()])
            .collect()
    });
    section("Not held again", &|done| {
        done.lost
            .iter()
            .map(|(id, origin)| [id.clone(), origin.clone(), done.what.done()])
            .collect()
    });
    section("Not shown to last thirty days", &|done| {
        done.endured
            .iter()
            .flat_map(|endured| &endured.unproven)
            .map(|(what, why)| [what.clone(), why.clone(), done.what.done()])
            .collect()
    });
    section("Not to hold on a degraded link", &|done| {
        done.meanwhile
            .iter()
            .flat_map(|meanwhile| &meanwhile.beyond)
            .map(|(id, origin, why)| [id.clone(), origin.clone(), why.clone()])
            .collect()
    });
    summary
}

/// A machine under QEMU, as a disturbance of its ways out asks it.
impl failing_over::Wire for Running {
    fn cable(&mut self, card: usize, plugged: bool) -> Result<(), Error> {
        Running::cable(self, card, plugged)
    }
}

/// A machine under QEMU, its hypervisor asked.
impl Hypervised for Running {
    fn reset(&mut self) -> Result<(), Error> {
        Running::reset(self)
    }

    fn reboots_in_place(&mut self, in_place: bool) -> Result<(), Error> {
        Running::reboots_in_place(self, in_place)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::time::{Duration, Instant};

    use atomos_output::Summary;
    use atomos_testkit::timeout::Timeout;

    use super::super::impairment::Impairment;
    use super::{Disturbance, Disturbed, Held, Hypervised, LeftOut, Meanwhile, World, summary};
    use crate::testing::failing_over::Wire;
    use crate::testing::qemu::{Asked, READ_AFTER};

    /// What a scripted machine's daemon says at what happens to it -- a
    /// line told, or its reset: nothing, or a line or several.
    type Daemon = Box<dyn FnMut(&str) -> Option<String>>;

    /// The stand-in of every machine the harness asks ([`Asked`]): its
    /// daemon is a function of what happens to the machine -- each line it
    /// is told, and its reset -- which says what the machine says then, as
    /// a machine's daemon answers; saying a script's lines in turn is one
    /// such function ([`Scripted::saying`]). Its time passes only as it is
    /// left or as its answers take it; and it keeps each line it was told,
    /// and each thing done to it, in order. The patience a told line is
    /// given is held to `within`; a wait for what was already said is not
    /// timed. Its errors are worded by it, not as `Running`'s are: each
    /// names the wait or the line it ended at, so that a test reads which
    /// step a run ended at, not how a machine under QEMU would say it.
    pub(in crate::testing) struct Scripted {
        /// Everything it said so far.
        said: String,
        /// What it says at each line it is told and at its reset, given
        /// that line or `reset`: nothing, or a line or several.
        daemon: Daemon,
        /// Each line it was told, and each thing done to it, in order.
        pub(in crate::testing) done: Vec<String>,
        /// How long each wait for what it says was to be.
        pub(in crate::testing) waited: Vec<Duration>,
        /// How long a line told it is to be waited for, where a test holds
        /// the harness to it.
        within: Option<fn(&str) -> Duration>,
        /// How long each answer takes of its time.
        answering: Duration,
        /// When its time began.
        started: Instant,
        /// How much of its time has passed.
        pub(in crate::testing) passed: Duration,
    }

    impl Scripted {
        /// One that has said that it booted, and says each of `answers` in
        /// turn -- a line, or several -- at each line it is told, and
        /// nothing once they are said.
        pub(in crate::testing) fn saying(answers: &[&str]) -> Self {
            let mut answers: VecDeque<String> =
                answers.iter().map(|answer| (*answer).to_owned()).collect();
            Self::by(Box::new(move |_| answers.pop_front()))
        }

        /// One that has said that it booted, whose daemon answers each line
        /// it is told with the line `daemon` makes of it.
        pub(in crate::testing) fn answering(
            mut daemon: impl FnMut(&str) -> String + 'static,
        ) -> Self {
            Self::by(Box::new(move |line| Some(daemon(line))))
        }

        /// One that has said `said` as it came up, and says nothing more.
        pub(in crate::testing) fn having_said(said: &str) -> Self {
            Self {
                said: said.to_owned(),
                ..Self::saying(&[])
            }
        }

        /// One that has said that it booted, whose daemon is `daemon`.
        fn by(daemon: Daemon) -> Self {
            Self {
                said: "[ 1.0] booted\n".to_owned(),
                daemon,
                done: Vec::new(),
                waited: Vec::new(),
                within: None,
                answering: Duration::ZERO,
                started: Instant::now(),
                passed: Duration::ZERO,
            }
        }

        /// And each line it is told waited for within what `patience` says
        /// of it, which every wait for its answer is held to.
        pub(in crate::testing) fn within(self, patience: fn(&str) -> Duration) -> Self {
            Self {
                within: Some(patience),
                ..self
            }
        }

        /// And each of its answers taking `answering` of its time.
        pub(in crate::testing) fn answering_in(self, answering: Duration) -> Self {
            Self { answering, ..self }
        }

        /// `what` done to it, kept in order with what it was told.
        fn undergo(&mut self, what: String) {
            self.done.push(what);
        }

        /// What its daemon says at `what` -- a line told, or its reset --
        /// said, a line ended where the answer does not end it.
        fn says_at(&mut self, what: &str) {
            if let Some(answer) = (self.daemon)(what) {
                self.said.push_str(&answer);
                if !answer.ends_with('\n') {
                    self.said.push('\n');
                }
            }
        }
    }

    impl Asked for Scripted {
        fn said(&self) -> Result<String, anyhow::Error> {
            Ok(self.said.clone())
        }

        fn tell(&mut self, line: &str) -> Result<(), anyhow::Error> {
            self.done.push(line.to_owned());
            self.says_at(line);
            Ok(())
        }

        fn until(
            &mut self,
            waiting_for: &str,
            patience: Duration,
            enough: &dyn Fn(&str) -> bool,
        ) -> Result<String, anyhow::Error> {
            self.waited.push(patience);
            if enough(&self.said) {
                Ok(self.said.clone())
            } else {
                anyhow::bail!("{waiting_for}: not said")
            }
        }

        fn told(
            &mut self,
            line: &str,
            patience: Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, anyhow::Error> {
            if let Some(within) = self.within {
                assert_eq!(patience, within(line), "the patience with {line:?}");
            }
            let from = self.said.len();
            self.tell(line)?;
            self.passed += self.answering;
            // Each line its answer gave, a serial console's carriage return
            // kept where the script writes one.
            self.said[from..]
                .split_terminator('\n')
                .find(|said| answered(said))
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("nothing answered {line:?}"))
        }

        fn now(&self) -> Instant {
            self.started + self.passed
        }

        fn pause(&mut self, how_long: Duration) {
            self.passed += how_long;
        }
    }

    /// The scripted machine's cables: each pulled or plugged kept in order
    /// with what it was told.
    impl Wire for Scripted {
        fn cable(&mut self, card: usize, plugged: bool) -> Result<(), anyhow::Error> {
            self.undergo(format!("card{card} {}", if plugged { "in" } else { "out" }));
            Ok(())
        }
    }

    /// The scripted machine's hypervisor: its reset kept, and then its
    /// boot's round said; whether a reboot starts it again in place kept.
    impl Hypervised for Scripted {
        fn reset(&mut self) -> Result<(), anyhow::Error> {
            self.undergo("reset".to_owned());
            self.says_at("reset");
            Ok(())
        }

        fn reboots_in_place(&mut self, in_place: bool) -> Result<(), anyhow::Error> {
            self.undergo(format!("reboots in place: {in_place}"));
            Ok(())
        }
    }

    #[test]
    fn a_scripted_machine_says_its_answers_in_turn_and_keeps_what_it_was_told() {
        // Requirement: the stand-in answers as a machine's daemon does --
        // each line told it answered by the next of its script, a wait
        // ending where what it said is enough, its time its own.
        // Technique: state transition over its script. Oracle: `Asked`'s
        // own contract, as `Running` keeps it.
        let mut machine =
            Scripted::saying(&["TESTD summary 1\n", "TESTD ok a:b", "TESTD summary 2"])
                .within(|_| Timeout::Answer.duration())
                .answering_in(READ_AFTER);
        machine.tell("ask").expect("said");
        assert_eq!(
            machine
                .until("its round", Duration::ZERO, &|said| said
                    .contains("summary"))
                .expect("its round"),
            "[ 1.0] booted\nTESTD summary 1\n"
        );
        let answer = machine
            .told("ask a:b", Timeout::Answer.duration(), &|line| {
                line.ends_with("a:b")
            })
            .expect("answered");
        assert_eq!(answer, "TESTD ok a:b");
        machine.pause(Timeout::Start.duration());
        // Its cables and its hypervisor's buttons ([`Wire`], [`Hypervised`])
        // kept with what it was told, a reset saying the next of its script.
        machine.cable(0, false).expect("pulled");
        machine.reboots_in_place(true).expect("kept");
        machine.reset().expect("reset");
        assert_eq!(
            machine.done,
            [
                "ask",
                "ask a:b",
                "card0 out",
                "reboots in place: true",
                "reset"
            ]
        );
        assert_eq!(machine.passed, READ_AFTER + Timeout::Start.duration());
        assert_eq!(machine.now() - machine.started, machine.passed);
        // Nothing left to say: a line told is answered by nothing, and a
        // wait for what it did not say ends at once.
        let silent = machine.told("ask c:d", Timeout::Answer.duration(), &|_| true);
        assert_eq!(
            silent.expect_err("nothing").to_string(),
            "nothing answered \"ask c:d\""
        );
        let unsaid = machine.until("a reboot", Duration::ZERO, &|said| {
            said.contains("rebooting")
        });
        assert_eq!(
            unsaid.expect_err("unsaid").to_string(),
            "a reboot: not said"
        );
        assert_eq!(
            machine.said().expect("said"),
            "[ 1.0] booted\nTESTD summary 1\nTESTD ok a:b\nTESTD summary 2\n"
        );
    }

    #[test]
    fn every_disturbance_a_step_names_is_the_one_the_run_does_by_that_word() {
        // Decision 0277 §3: a step's `disturb` takes the words
        // `--leave-out` takes for the disturbances -- the configuration's
        // list of them is the run's, in the run's order, and each names its
        // own. Technique: exhaustive over the words. Oracle: `--leave-out`'s
        // own word of each disturbance.
        let words: Vec<&str> = Disturbance::ALL
            .iter()
            .filter_map(|what| what.left_out_by().word())
            .collect();
        assert_eq!(
            words,
            atomos_config::schema::operator_tests::steps::DISTURBANCES
        );
        for word in words {
            assert_eq!(
                Disturbance::named(word).and_then(|what| what.left_out_by().word()),
                Some(word)
            );
        }
        assert_eq!(Disturbance::named("lightning"), None);
    }

    #[test]
    fn a_step_holds_the_machine_to_the_derived_claims_that_held_and_never_to_a_test() {
        // F2 (b): after an act, what held of the claims derived from the
        // configuration is asked again -- the operator's tests are asked
        // once, never again (Q-186).
        let held = Held::derived(
            "TESTD ok system:hostname/live [hostname:4]\n\
             TESTD ok tests:backup [tests.file:9]\n\
             TESTD failed services:running/a [services:3]\tdown\n",
            // The prober's own daemon's line of the prober itself: not the
            // image's, and asked again by no round of it.
            "TESTD probed ok ssh:reachable/private [ssh:5]\n\
             TESTD probed ok tests:page/1 [tests.steps.http:12]\n\
             TESTD ok packages:installed/nmap [packages:18]\n",
            "",
        );
        assert_eq!(
            held.every.keys().map(String::as_str).collect::<Vec<_>>(),
            ["ssh:reachable/private", "system:hostname/live"]
        );
        assert_eq!(held.tests, Vec::<String>::new());
    }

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
            "TESTD full upper 1073741824\nTESTD full pool data at /srv/home\tnot full after \
             300 s, 52428800 bytes in\nTESTD full done\n",
            &["data"],
        )
        .expect_err("the pool was not seen full");
        assert_eq!(
            why.to_string(),
            "a place it writes to was not filled, or not seen full: pool data at /srv/home: not \
             full after 300 s, 52428800 bytes in"
        );
    }

    #[test]
    fn a_coverage_run_leaves_out_each_disturbance_that_starts_the_machine_again_and_no_other() {
        // Technique: equivalence partitions of the run -- one that measures
        // coverage, one that does not -- over every disturbance. Oracle: the
        // coordinator's ruling of 2026-12-25 on projecttests7b's review,
        // finding 2: the reset button and a reboot left out of a coverage
        // run, each said by the word that leaves it out, and nothing else.
        let every = Disturbance::ALL.to_vec();
        let (done, left) = Disturbance::measurable(every.clone(), true);
        assert_eq!(left, [Disturbance::Reset, Disturbance::Reboot]);
        assert_eq!(
            done,
            every
                .iter()
                .copied()
                .filter(|disturbance| !left.contains(disturbance))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            left.iter()
                .map(|disturbance| disturbance.word())
                .collect::<Vec<_>>(),
            ["reset", "reboot"]
        );
        assert_eq!(
            Disturbance::measurable(every.clone(), false),
            (every, Vec::new())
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
        assert_eq!(
            Disturbance::Degraded(Impairment::DELAY).left_out_by(),
            LeftOut::Delay
        );
        assert_eq!(
            Disturbance::Degraded(Impairment::LOSS).left_out_by(),
            LeftOut::Loss
        );
        assert_eq!(
            Disturbance::Degraded(Impairment::DELAY).done(),
            "every wired segment's frames held 75 to 125 ms (ITU-T Y.1541 class 0)"
        );
        assert_eq!(
            Disturbance::Degraded(Impairment::LOSS).done(),
            "every wired segment's frames lost at 1.00 % (3GPP TS 23.203 QCI 1)"
        );
        let degrading: Vec<Disturbance> = Disturbance::ALL
            .into_iter()
            .filter(|what| matches!(what, Disturbance::Degraded(_)))
            .collect();
        assert_eq!(
            degrading,
            [
                Disturbance::Degraded(Impairment::DELAY),
                Disturbance::Degraded(Impairment::LOSS)
            ]
        );
        // The record names the round after each by its word, which
        // `--leave-out` reads back as the same disturbance: none is nameless.
        // A degraded link's claims lost meanwhile are lost as much.
        for what in Disturbance::ALL {
            let degraded = matches!(what, Disturbance::Degraded(_));
            let done = Disturbed {
                what,
                lost: vec![("tests:a".to_owned(), "tests.a:1:3".to_owned())],
                meanwhile: degraded.then(|| Meanwhile {
                    lost: vec![("tests:b".to_owned(), "tests.b:2:3".to_owned())],
                    beyond: Vec::new(),
                }),
                took: None,
                said: "TESTD ok tests:a [tests.a:1:3]\n".to_owned(),
                endured: None,
            };
            assert_eq!(done.word().parse::<LeftOut>(), Ok(what.left_out_by()));
            let lost: Vec<String> = done.lost_ids().into_iter().collect();
            if degraded {
                assert_eq!(lost, ["tests:a", "tests:b"]);
            } else {
                assert_eq!(lost, ["tests:a"]);
            }
            assert_eq!(done.said(), "TESTD ok tests:a [tests.a:1:3]\n");
        }
    }

    #[test]
    fn a_claim_is_lost_where_neither_machine_said_it_held_again() {
        // Technique: partition -- held again by the machine, by the prober,
        // failed, not said at all. Oracle: the disturbing run's rule
        // (the manual's "How a machine is tested", "Disturbing the
        // machine"): every claim that held holds again.
        let held = Held {
            every: std::collections::BTreeMap::from(
                ["a:inside", "a:outside", "a:failed", "a:silent"]
                    .map(|id| (id.to_owned(), format!("{id}:1"))),
            ),
            tests: Vec::new(),
            attacks: std::collections::BTreeSet::new(),
        };
        let said = "TESTD ok a:inside [a:inside:1]\n\
                    TESTD probed ok a:outside [a:outside:1]\n\
                    TESTD failed a:failed [a:failed:1]\tno\n";
        assert_eq!(
            super::lost(&held, said),
            [
                ("a:failed".to_owned(), "a:failed:1".to_owned()),
                ("a:silent".to_owned(), "a:silent:1".to_owned())
            ]
        );
    }

    #[test]
    fn an_attack_the_round_after_leaves_to_the_attack_round_is_not_lost_and_nothing_else_is() {
        // Requirement: decision 0152, amended 2026-12-25 -- a round on the
        // daemon's line makes no attack, and an attack held at the start is
        // not lost by it. Technique: partition over the kind (an attack, a
        // claim of another kind) and the reason it is said elsewhere (the
        // attack round's, another), and an attack that never held. Oracle:
        // the daemon's own reason, atomos_test_world::answer::THE_ATTACK_ROUND.
        use atomos_test_world::answer::THE_ATTACK_ROUND;
        let claims = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\tworkload\tbash\n\
                      layers:lower_layers_serve\t3\tlayers:-\tattack\tworkload\tbash\n\
                      exhaustion:log_flood\t3\texhaustion:-\tattack\tworkload\tbash\n\
                      layers:floor\t2\tlayers:-\tcommand-succeeds\tbash\n";
        let held = Held::of(
            "TESTD ok exhaustion:fork_bomb [exhaustion:-]\n\
             TESTD ok layers:lower_layers_serve [layers:-]\n\
             TESTD ok layers:floor [layers:-]\n\
             TESTD failed exhaustion:log_flood [exhaustion:-]\tno\n",
            "",
            claims,
        );
        let said = format!(
            "TESTD elsewhere exhaustion:fork_bomb [exhaustion:-]\t{THE_ATTACK_ROUND}\n\
             TESTD elsewhere layers:lower_layers_serve [layers:-]\tasked from a network\n\
             TESTD elsewhere layers:floor [layers:-]\t{THE_ATTACK_ROUND}\n\
             TESTD elsewhere exhaustion:log_flood [exhaustion:-]\t{THE_ATTACK_ROUND}\n"
        );
        assert_eq!(
            super::lost(&held, &said),
            [
                ("layers:floor".to_owned(), "layers:-".to_owned()),
                (
                    "layers:lower_layers_serve".to_owned(),
                    "layers:-".to_owned()
                )
            ]
        );
        assert_eq!(
            held.again(&said).keys().collect::<Vec<_>>(),
            ["exhaustion:fork_bomb"],
            "an attack that never held is not made held by being left to the round"
        );
    }

    #[test]
    fn each_round_after_a_disturbance_is_its_entries_by_its_word() {
        // Technique: partition -- a claim lost again and one that held.
        // Oracle: decision 0277 §6's phases, `after:<word>`.
        use crate::testing::record::{Outcome, Phase, Subject};
        let claims = "a:one\t4\ta.one:1\tfile-equals\t/a\t1\n\
                      a:two\t4\ta.two:2\tfile-equals\t/b\t2\n";
        let image = "TESTD ok a:one [a.one:1]\nTESTD ok a:two [a.two:2]\n";
        let answered = crate::testing::report::answers(
            claims,
            (image, ""),
            (
                &std::collections::BTreeMap::new(),
                &std::collections::BTreeMap::new(),
            ),
        );
        let run = std::path::Path::new("/var/tmp/run");
        let subject = Subject::new("gw", (std::path::Path::new("gw.efi"), None, None), run);
        let first = subject.first(&answered);
        let done = [Disturbed {
            what: Disturbance::Reset,
            lost: vec![("a:one".to_owned(), "a.one:1".to_owned())],
            meanwhile: None,
            took: None,
            said: "TESTD failed a:one [a.one:1]\t/a holds \"0\"\nTESTD ok a:two [a.two:2]\n"
                .to_owned(),
            endured: None,
        }];
        let after: Vec<(String, Phase, Outcome, String)> =
            super::after_each(&done, &subject, &first)
                .into_iter()
                .map(|entry| (entry.id, entry.phase, entry.outcome, entry.reason))
                .collect();
        assert_eq!(
            after,
            [
                (
                    "a:one".to_owned(),
                    Phase::After("reset"),
                    Outcome::Failed,
                    "/a holds \"0\"".to_owned()
                ),
                (
                    "a:two".to_owned(),
                    Phase::After("reset"),
                    Outcome::Held,
                    String::new()
                ),
            ]
        );
    }

    #[test]
    fn a_member_is_stopped_only_where_one_is_beside_it_and_brought_back_after_its_own() {
        let refused =
            super::member_stopped(None, &mut Scripted::saying(&[])).expect_err("none beside it");
        assert_eq!(
            refused.to_string(),
            "no member of its cluster is booted beside it"
        );
        // Nothing to bring back after any other disturbance, or where none
        // was stopped.
        let mut image = Scripted::saying(&[]);
        super::member_back(Disturbance::Disk, None, &mut image).expect("nothing to do");
        super::member_back(Disturbance::Member, None, &mut image).expect("none was stopped");
        assert!(image.done.is_empty(), "nothing asked: {:?}", image.done);
        // A member beside it whose hypervisor cannot be asked: neither
        // stopped nor brought back, and said so by its name.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut member = crate::testing::qemu::tests::unaskable(temporary.path());
        for refused in [
            super::member_stopped(Some(&member), &mut Scripted::saying(&[])),
            super::member_back(Disturbance::Member, Some(&member), &mut image),
        ] {
            let said = atomos_error::said(refused.expect_err("not asked").as_ref());
            assert!(said.starts_with("gw's hypervisor: "), "{said}");
        }
        // Nor its cables nor its buttons, each said by its name.
        let hypervised: &mut dyn super::Hypervised = &mut member;
        for refused in [
            hypervised.reset(),
            hypervised.reboots_in_place(true),
            hypervised.cable(0, false),
        ] {
            let said = atomos_error::said(refused.expect_err("not asked").as_ref());
            assert!(said.starts_with("gw's hypervisor: "), "{said}");
        }
        // Its wire's checks keep the test's own clock, and a pause of none
        // goes on at once.
        let wire: &mut dyn crate::testing::failing_over::Wire = &mut member;
        let before = std::time::Instant::now();
        wire.pause(std::time::Duration::ZERO);
        assert!(wire.now() >= before);
        drop(member);
    }

    #[test]
    fn a_member_of_a_cluster_beside_another_is_taken_away_unless_left_out() {
        // A member of a cluster beside another (decision 0148), that member
        // taken away -- and left in, by its word.
        let clustered = World {
            member: true,
            ..World::default()
        };
        let done = [
            LeftOut::Cables,
            LeftOut::Disk,
            LeftOut::Reset,
            LeftOut::Reboot,
        ];
        assert_eq!(Disturbance::chosen(&done, clustered), [Disturbance::Member]);
        let mut and_member = done.to_vec();
        and_member.push(LeftOut::Member);
        assert_eq!(Disturbance::chosen(&and_member, clustered), []);
        assert_eq!(Disturbance::Member.done(), "a member of its cluster gone");
        assert!(
            Disturbance::Member
                .step()
                .starts_with("Stop another member of its cluster")
        );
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
            member: true,
        };
        assert_eq!(
            Disturbance::chosen(&[], everything),
            [
                Disturbance::Degraded(Impairment::DELAY),
                Disturbance::Degraded(Impairment::LOSS),
                Disturbance::Cables,
                Disturbance::Provider,
                Disturbance::Air,
                Disturbance::Uplink,
                Disturbance::Dhcp,
                Disturbance::Dns,
                Disturbance::Disk,
                Disturbance::Member,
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
                Disturbance::Member,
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
            [
                Disturbance::Degraded(Impairment::DELAY),
                Disturbance::Degraded(Impairment::LOSS)
            ]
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
        for impairment in [Impairment::DELAY, Impairment::LOSS] {
            let what = Disturbance::Degraded(impairment);
            assert!(what.step().contains(" on its wired segments, "), "{what:?}");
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
                meanwhile: None,
                took: None,
                said: String::new(),
                endured: None,
            },
            Disturbed {
                what: Disturbance::Reset,
                lost: vec![(
                    "services:resolver/office".to_owned(),
                    "networks.role:41".to_owned(),
                )],
                meanwhile: None,
                took: None,
                said: String::new(),
                endured: None,
            },
            Disturbed {
                what: Disturbance::Uplink,
                lost: Vec::new(),
                meanwhile: None,
                took: Some("out by lte in 2.1 s, back by fibre in 1.0 s".to_owned()),
                said: String::new(),
                endured: None,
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
        // summary the manual's "How a machine is tested" describes.
        let came = [
            Disturbed {
                what: Disturbance::Degraded(Impairment::DELAY),
                lost: Vec::new(),
                meanwhile: Some(Meanwhile {
                    lost: Vec::new(),
                    beyond: vec![(
                        "tests:fast".to_owned(),
                        "tests.latency:3".to_owned(),
                        "a connection made within 5 ms".to_owned(),
                    )],
                }),
                took: Some("812 frames held 75 to 124 ms, 100 ms on average".to_owned()),
                said: String::new(),
                endured: None,
            },
            Disturbed {
                what: Disturbance::Degraded(Impairment::LOSS),
                lost: vec![("tests:page".to_owned(), "tests.http:9".to_owned())],
                meanwhile: Some(Meanwhile {
                    lost: vec![("dns:resolves/lan".to_owned(), "networks.role:7".to_owned())],
                    beyond: Vec::new(),
                }),
                took: Some("9 of 900 frames lost, 1.00 %".to_owned()),
                said: String::new(),
                endured: None,
            },
        ];
        assert!(came[0].recovered(), "what cannot hold fails nothing");
        assert!(!came[1].recovered());
        let delayed = "every wired segment's frames held 75 to 125 ms (ITU-T Y.1541 class 0)";
        let lossy = "every wired segment's frames lost at 1.00 % (3GPP TS 23.203 QCI 1)";
        let delay_came = "812 frames held 75 to 124 ms, 100 ms on average; every claim held \
                          meanwhile; 1 cannot on such a link; every claim held again";
        let mut expected = Summary::new("Disturbing FAILED");
        expected
            .row(["Image", "gw.qcow2"])
            .row([delayed, delay_came])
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
            .row([delayed, delay_came])
            .section("Not to hold on a degraded link")
            .row([
                "tests:fast",
                "tests.latency:3",
                "a connection made within 5 ms",
            ]);
        assert_eq!(summary("gw.qcow2", &came[..1]), passed);
    }

    #[test]
    fn a_member_back_is_waited_for_until_the_quorum_is_whole_again() {
        // Requirement: decision 0148, amended 2026-12-26 -- once the member
        // that was stopped goes on, nothing else is done to the machine
        // before the other voters keep the quorum without it. Technique:
        // equivalence partitioning over the daemon's answer: kept, not
        // kept, none. Oracle: the daemon's own line, `TESTD quorum whole`.
        let mut kept = Scripted::saying(&["TESTD quorum whole\n"]);
        super::whole_again(&mut kept).expect("whole again");
        assert_eq!(kept.done, ["quorum"]);
        let mut short = Scripted::saying(&[
            "TESTD quorum whole\tthe other voters did not keep the cluster's quorum without this \
             one within 240 s -- 1 of the 2 other voters reached\n",
        ]);
        let refused = super::whole_again(&mut short).expect_err("not whole");
        assert_eq!(
            refused.to_string(),
            "its cluster's quorum was not whole again once the member went on: the other voters \
             did not keep the cluster's quorum without this one within 240 s -- 1 of the 2 other \
             voters reached"
        );
        let mut silent = Scripted::saying(&["TESTD round 2\n"]);
        assert_eq!(
            super::whole_again(&mut silent)
                .expect_err("unanswered")
                .to_string(),
            "nothing answered \"quorum\""
        );
        assert!(super::WHOLE_AGAIN > atomos_test_world::answer::VOTER_WAITED);
    }

    /// What a daemon says of its long run where its resources last: the
    /// machine's own, a unit's memory and descriptors, the journal and a
    /// file system, and the summary.
    const LASTING: &str = "TESTD endured lasts memory machine\tlevel and slope\n\
        TESTD endured lasts threads machine\tlevel and slope\n\
        TESTD endured lasts memory system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts descriptors system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts journal /var/log/journal\tlevel and slope\n\
        TESTD endured lasts disk /\tlevel and slope\n\
        TESTD endured summary 6 last, 0 exhausts, 0 unjudged\n";

    /// And where the machine's memory is exhausted, no file system was
    /// judged, and the summary counts a judgement more than was said.
    const EXHAUSTING: &str = "TESTD endured exhausts memory machine\tlevel and slope\n\
        TESTD endured lasts threads machine\tlevel and slope\n\
        TESTD endured lasts memory system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts descriptors system.slice/a.service\tlevel and slope\n\
        TESTD endured lasts journal /var/log/journal\tlevel and slope\n\
        TESTD endured summary 5 last, 1 exhausts, 0 unjudged\n";

    #[test]
    fn the_long_run_samples_the_machine_judges_its_resources_and_asks_every_claim_again() {
        // Requirement (M0.138): through the long run each resource sampled,
        // each judged by its slope; a growth that would exhaust its budget
        // within thirty days fails. Technique: state transition over the
        // daemon's line -- sample, endured, ask. Oracle: the specification
        // of the lines (docs/boot/testd.md).
        let mut image =
            Scripted::saying(&["TESTD sampling every 600 s\n", LASTING, "TESTD round 2\n"]);
        let endured = super::lived(&mut image, super::LIVED).expect("lived");
        assert_eq!(image.done, ["sample", "endured", "ask"]);
        // Left to itself the whole of the long run, by its own time.
        assert_eq!(image.passed, super::LIVED);
        assert_eq!(
            endured,
            super::Endurance {
                counted: atomos_test_world::endurance::Summary {
                    lasting: 6,
                    exhausting: 0,
                    unjudged: 0,
                },
                unproven: Vec::new(),
            }
        );

        // One exhausting, and a judgement the console lost.
        let mut image = Scripted::saying(&["TESTD sampling every 600 s\n", EXHAUSTING]);
        let endured = super::lived(&mut image, Duration::ZERO).expect("lived");
        assert_eq!(endured.counted.lasting, 5);
        assert_eq!(endured.unproven.len(), 3, "{:?}", endured.unproven);
        assert_eq!(
            endured.unproven[1],
            ("disk".to_owned(), "judged of nothing".to_owned())
        );
        assert_eq!(
            endured.unproven.first(),
            Some(&(
                "memory machine".to_owned(),
                "exhausts: level and slope".to_owned()
            ))
        );
        assert_eq!(
            endured.unproven.last(),
            Some(&(
                "its judgements".to_owned(),
                "6 said, 5 read: the console lost the rest".to_owned()
            ))
        );

        // A summary whose counts no count holds: lost, never an overflow,
        // which aborts the host's release build.
        let beyond = super::Endurance::of(
            &[],
            atomos_test_world::endurance::Summary {
                lasting: usize::MAX,
                exhausting: 1,
                unjudged: 0,
            },
        );
        assert_eq!(
            beyond.unproven.last(),
            Some(&(
                "its judgements".to_owned(),
                "more than can be counted said, 0 read: the console lost the rest".to_owned()
            ))
        );
    }

    #[test]
    fn a_long_run_whose_daemon_does_not_sample_or_judge_is_no_long_run() {
        // Technique: partition of the daemon's refusals. Oracle: no verdict
        // without samples and their judgement.
        let mut refusing = Scripted::saying(&["TESTD sampling\tno thread to sample in\n"]);
        let refused = super::lived(&mut refusing, Duration::ZERO).expect_err("refused");
        assert!(
            atomos_error::said(refused.as_ref()).contains("not sampled: TESTD sampling\tno thread"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let mut silent = Scripted::saying(&[
            "TESTD sampling every 600 s\n",
            "TESTD endured lasts memory machine\tx\n",
        ]);
        let silence = super::lived(&mut silent, Duration::ZERO).expect_err("not judged");
        assert!(
            atomos_error::said(silence.as_ref()).contains("each resource judged by its slope"),
            "{}",
            atomos_error::said(silence.as_ref())
        );
    }

    #[test]
    fn the_long_run_s_summary_says_what_lasts_and_names_what_does_not() {
        // Technique: decision table -- every resource lasts, one does not.
        // Oracle: the row's rule: one resource not shown to last fails the
        // run, named with why.
        let long_run = |unproven: Vec<(String, String)>| Disturbed {
            what: Disturbance::Time,
            lost: Vec::new(),
            meanwhile: None,
            took: None,
            said: String::new(),
            endured: Some(super::Endurance {
                counted: atomos_test_world::endurance::Summary {
                    lasting: 137 - unproven.len(),
                    exhausting: unproven.len(),
                    unjudged: 3,
                },
                unproven,
            }),
        };
        let lasting = [long_run(Vec::new())];
        assert!(lasting[0].recovered());
        let mut expected = Summary::new("Disturbing passed");
        expected.row(["Image", "gw.qcow2"]).row([
            "some eight hours of its own passed",
            "137 resources last thirty days by their slope, 0 exhaust, 3 lived too short to judge; \
             every claim held again",
        ]);
        assert_eq!(summary("gw.qcow2", &lasting), expected);
        let exhausting = [long_run(vec![(
            "descriptors system.slice/a.service".to_owned(),
            "exhausts: gone in 3.0 days".to_owned(),
        )])];
        assert!(!exhausting[0].recovered());
        let mut expected = Summary::new("Disturbing FAILED");
        expected
            .row(["Image", "gw.qcow2"])
            .row([
                "some eight hours of its own passed",
                "136 resources last thirty days by their slope, 1 exhaust, 3 lived too short to \
                 judge; every claim held again",
            ])
            .section("Not shown to last thirty days")
            .row([
                "descriptors system.slice/a.service",
                "exhausts: gone in 3.0 days",
                "some eight hours of its own passed",
            ]);
        assert_eq!(summary("gw.qcow2", &exhausting), expected);
    }

    #[test]
    fn what_held_first_is_every_claim_of_both_and_the_tests_left_to_the_prober() {
        // Requirement: a disturbance's rounds hold the machine to what held
        // in its first, of both machines, and the operator's tests the
        // prober asks are asked of it in every round. Technique:
        // example-based over a first round of both daemons; oracle: the
        // daemons' own lines.
        let held = Held::of(
            "TESTD ok system:hostname [hostname:2]\n\
             TESTD elsewhere ssh:closed/lan [ssh:-]\tasked from a network\n\
             TESTD elsewhere tests:quick [tests.latency:3]\tasked from a network\n\
             TESTD failed system:locale [locale:4]\tC\n\
             TESTD summary 1 answered, 1 failed, 2 elsewhere, 0 unbuilt\n",
            "TESTD probed ok ssh:closed/lan [ssh:-]\n\
             TESTD probed summary 1 answered, 0 failed\n\
             TESTD probed ok tests:quick [tests.latency:3]\n",
            "",
        );
        assert_eq!(
            held.every.keys().collect::<Vec<_>>(),
            ["ssh:closed/lan", "system:hostname", "tests:quick"]
        );
        assert_eq!(held.tests, ["tests:quick"]);
    }

    /// What held in the first round of the image and of the prober that
    /// the degraded link's rounds are held to.
    fn held_by_both() -> Held {
        Held::of(
            "TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD elsewhere ssh:closed/lan [networks.role:9]\tfrom a network\n\
             TESTD elsewhere tests:quick [tests.latency:3]\tfrom a network\n\
             TESTD elsewhere tests:page [tests.http:7]\tfrom a network\n\
             TESTD summary 1 answered, 0 failed, 3 elsewhere, 0 unbuilt\n",
            "TESTD probed ok ssh:closed/lan [networks.role:9]\n\
             TESTD probed summary 1 answered, 0 failed\n\
             TESTD probed ok tests:quick [tests.latency:3]\n\
             TESTD probed ok tests:page [tests.http:7]\n",
            "",
        )
    }

    #[test]
    fn every_claim_of_both_machines_is_asked_beside_each_other_while_the_link_is_degraded_and_again()
     {
        // Requirement: M3.175 and its cost (M3.197) -- while a link is
        // degraded, every claim of both machines is asked, the prober's
        // round and the operator's tests it asks beside the image's round,
        // and again once it is clear; a claim that held and does not hold
        // meanwhile is lost, one the link rules out is said apart; the link
        // is clear again afterwards, the round failed or not. Technique:
        // scenario with scripted daemons, the order of what each was told;
        // oracle: the brief's rule and the claims' kinds.
        use super::super::impairment::{Conditions, Line};

        let held = held_by_both();
        let claims = "tests:quick\tL4\ttests.latency:3\tlatency\tlan\tlan\ttcp/53\t100\n";
        let mut image = Scripted::saying(&[
            // Meanwhile its own claim fails; again it holds.
            "TESTD failed dns:asks/lan [networks.role:4]\tno answer\nTESTD summary 0\n",
            "TESTD ok dns:asks/lan [networks.role:4]\nTESTD summary 1\n",
        ]);
        let mut prober = Scripted::saying(&[
            "TESTD probed ok ssh:closed/lan [networks.role:9]\n\
             TESTD probed summary 1 answered, 0 failed\n",
            "TESTD probed failed tests:quick [tests.latency:3]\ttook 210 ms\n",
            "TESTD probed ok tests:page [tests.http:7]\n",
            // Again, once clear: everything but the page.
            "TESTD probed ok ssh:closed/lan [networks.role:9]\n\
             TESTD probed summary 1 answered, 0 failed\n",
            "TESTD probed ok tests:quick [tests.latency:3]\n",
            "TESTD probed failed tests:page [tests.http:7]\ttimed out\n",
        ]);
        let links = Conditions::default();
        let what = Disturbance::Degraded(Impairment::DELAY);
        let Disturbed {
            meanwhile,
            lost,
            took,
            said,
            ..
        } = super::degraded(
            Impairment::DELAY,
            (&mut image, Some(&mut prober)),
            &[],
            (&links, claims),
            &held,
        )
        .expect("asked meanwhile and again")
        .of(what);
        let meanwhile = meanwhile.expect("a degraded link's meanwhile");
        assert_eq!(
            meanwhile.lost,
            [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
        );
        assert_eq!(meanwhile.beyond.len(), 1);
        assert_eq!(meanwhile.beyond[0].0, "tests:quick");
        assert!(
            meanwhile.beyond[0]
                .2
                .starts_with("a connection made within 100 ms"),
            "{:?}",
            meanwhile.beyond
        );
        assert_eq!(lost, [("tests:page".to_owned(), "tests.http:7".to_owned())]);
        assert_eq!(
            took.as_deref(),
            Some("0 frames held 0 to 0 ms, 0 ms on average")
        );
        // What both machines said meanwhile and again, which the run's
        // record reads: each round the image's first, then the prober's
        // and each test it asked.
        assert!(
            said.starts_with("TESTD failed dns:asks/lan [networks.role:4]\tno answer\n")
                && said.contains("TESTD probed failed tests:quick [tests.latency:3]")
                && said.contains("TESTD ok dns:asks/lan [networks.role:4]\n")
                && said.ends_with("TESTD probed failed tests:page [tests.http:7]\ttimed out\n"),
            "{said}"
        );
        // Each machine asked in each round: the image told first, so that
        // its daemon answers while the prober asks.
        assert_eq!(image.done, ["ask", "ask"]);
        assert_eq!(
            prober.done,
            [
                "ask",
                "ask tests:quick",
                "ask tests:page",
                "ask",
                "ask tests:quick",
                "ask tests:page"
            ]
        );
        // The link is clear again: a frame passes as it comes.
        let now = std::time::Instant::now();
        assert_eq!(links.departure(&mut Line::seeded(1), now), Some(now));
    }

    #[test]
    fn a_degraded_link_s_round_that_does_not_end_fails_and_the_link_is_cleared_all_the_same() {
        // Requirement: M3.175 -- a round that does not end fails the
        // disturbance, said with the round it was, and the link is clear
        // again all the same. Technique: error guessing with silent scripted
        // daemons; oracle: the wait's own words.
        use super::super::impairment::{Conditions, Line};

        let held = held_by_both();
        let links = Conditions::default();
        let now = std::time::Instant::now();
        let mut silent = Scripted::saying(&[]);
        let mut quiet = Scripted::saying(&[]);
        let why = super::degraded(
            Impairment::LOSS,
            (&mut silent, Some(&mut quiet)),
            &[],
            (&links, ""),
            &held,
        )
        .expect_err("no round");
        assert_eq!(why.to_string(), "the prober's round meanwhile: not said");
        assert_eq!(links.departure(&mut Line::seeded(1), now), Some(now));
        let mut silent = Scripted::saying(&[]);
        let why = super::degraded(
            Impairment::LOSS,
            (&mut silent, None),
            &[],
            (&links, ""),
            &held,
        )
        .expect_err("no round");
        assert_eq!(why.to_string(), "every claim answered meanwhile: not said");
    }

    /// A claim that held, and a round of the image's daemon that finds it
    /// failed, one that finds it again, and one of the prober that holds
    /// its own.
    fn a_settling() -> (Held, &'static str, &'static str, &'static str) {
        let held = Held::derived(
            "TESTD ok dns:asks/lan [networks.role:4]\n",
            "TESTD probed ok ssh:closed/lan [ssh:2]\n",
            "",
        );
        let lost = "TESTD failed dns:asks/lan [networks.role:4]\tno answer\n\
                    TESTD summary 0 answered, 1 failed\n";
        let again = "TESTD ok dns:asks/lan [networks.role:4]\n\
                     TESTD summary 1 answered, 0 failed\n";
        let round = "TESTD probed ok ssh:closed/lan [ssh:2]\n\
                     TESTD probed summary 1 answered, 0 failed\n";
        (held, lost, again, round)
    }

    /// A clock that reads `seconds`, one after the other, as the time since
    /// its origin.
    fn reading(seconds: &[u64]) -> impl FnMut() -> std::time::Duration + use<> {
        let mut readings = seconds
            .iter()
            .map(|second| std::time::Duration::from_secs(*second))
            .collect::<Vec<_>>()
            .into_iter();
        move || readings.next().expect("a reading of the clock")
    }

    #[test]
    fn a_machine_is_asked_round_after_round_until_what_held_holds_again_or_the_bound_is_over() {
        // F2 (b) -- requirement: after a test's act, every derived claim that
        // held is asked again until it holds again, within a bound.
        // Technique: state transition -- a round that finds one lost, then
        // one that finds it again; and a bound already over after the
        // first. Each round after a disturbance is waited for RECOVERING.
        // Oracle: the daemons' own lines, and the waits each was given.
        let (held, lost, again, round) = a_settling();
        let mut image = Scripted::saying(&[lost, again]);
        let mut prober = Scripted::saying(&[round, round]);
        let timing = (super::FirstRound::Again, super::SETTLING);
        let settled =
            super::settled((&mut image, Some(&mut prober)), &[], &held, timing).expect("settled");
        assert!(settled.is_empty(), "{settled:?}");
        assert_eq!(image.done, ["ask", "ask"]);
        let waits = [super::RECOVERING, super::RECOVERING];
        assert_eq!(
            (image.waited, prober.waited),
            (waits.to_vec(), waits.to_vec())
        );
        let mut image = Scripted::saying(&[lost]);
        let mut prober = Scripted::saying(&[round]);
        let unsettled = super::settled(
            (&mut image, Some(&mut prober)),
            &[],
            &held,
            (super::FirstRound::Again, std::time::Duration::ZERO),
        )
        .expect("asked");
        assert_eq!(
            unsettled,
            [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
        );
        assert_eq!(image.done, ["ask"]);
    }

    /// Requirement decision 0277 §3, by the coordinator's ruling of
    /// 2026-12-26: a held world's first settling begins with its machines'
    /// first round of the boot, waited for a first round's time, and its
    /// five minutes begin where that round ends. Technique: boundary value
    /// analysis on a scripted clock -- a first round of six minutes, then
    /// one that finds the claim again, passes (timed from the settling's
    /// start, it would have ended after the first). Oracle: the daemons'
    /// own lines, and the waits each was given.
    #[test]
    fn a_first_round_of_the_boot_longer_than_the_bound_is_asked_again_after_it() {
        let (held, lost, again, round) = a_settling();
        let mut image = Scripted::saying(&[lost, again]);
        let mut prober = Scripted::saying(&[round, round]);
        let timing = (super::FirstRound::OfTheBoot, super::SETTLING);
        let settled = super::settled_by(
            (&mut image, Some(&mut prober)),
            &[],
            &held,
            timing,
            &mut reading(&[0, 360, 420]),
        )
        .expect("settled");
        assert!(settled.is_empty(), "{settled:?}");
        assert_eq!(image.done, ["ask", "ask"]);
        let waits = [crate::testing::PROBING, super::RECOVERING];
        assert_eq!(
            (image.waited, prober.waited),
            (waits.to_vec(), waits.to_vec())
        );
    }

    /// Requirement decision 0277 §3, by the coordinator's ruling of
    /// 2026-12-26: a claim still failing five minutes after the machines'
    /// first round of the boot ended fails the settling and is named.
    /// Technique: boundary value analysis on a scripted clock -- rounds
    /// that end 140 s and then 300 s after the first round's end. Oracle:
    /// the claim and where it was written, as the daemon said them.
    #[test]
    fn a_claim_failing_five_minutes_after_the_first_round_of_the_boot_is_named() {
        let (held, lost, _, round) = a_settling();
        let mut image = Scripted::saying(&[lost, lost, lost]);
        let mut prober = Scripted::saying(&[round, round, round]);
        let timing = (super::FirstRound::OfTheBoot, super::SETTLING);
        let unsettled = super::settled_by(
            (&mut image, Some(&mut prober)),
            &[],
            &held,
            timing,
            &mut reading(&[0, 360, 500, 660]),
        )
        .expect("asked");
        assert_eq!(
            unsettled,
            [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
        );
        assert_eq!(image.done, ["ask", "ask", "ask"]);
    }

    /// Requirement decision 0277 §3: error guessing -- a machine that does
    /// not answer a round after a test's act is the step's error, never a
    /// machine settled. Oracle: the daemon said nothing.
    #[test]
    fn a_machine_that_does_not_answer_a_round_after_an_act_is_an_error() {
        let held = Held::derived("TESTD ok dns:asks/lan [networks.role:4]\n", "", "");
        let mut silent = Scripted::saying(&[]);
        let timing = (super::FirstRound::Again, super::SETTLING);
        let refused =
            super::settled((&mut silent, None), &[], &held, timing).expect_err("nothing answered");
        assert!(
            atomos_error::said(refused.as_ref()).contains("every claim answered again"),
            "{refused:?}"
        );
    }

    /// Requirement decision 0277 §3: a test's world's machines as its steps
    /// take them -- the image on its line, no prober where there is none,
    /// the providers it dials -- and a disturbance the machines cannot do,
    /// the step's error. Oracle: what the machine said, and the
    /// disturbance's own refusal.
    #[test]
    fn a_world_s_machines_are_asked_on_their_lines_and_disturbed_as_the_run_disturbs_them() {
        use super::super::impairment::Conditions;
        use crate::testing::steps::Pair as _;
        let run = tempfile::tempdir().expect("a run");
        let serial = run.path().join("serial.log");
        // Its kernel's verdict of Secure Boot first, as every boot says it
        // (`Running::said`), then its daemon's summary.
        let said = "[ 0.0] Secure boot enabled\n[ 1.0] TESTD summary 0 answered, 0 failed\n";
        std::fs::write(&serial, said).expect("said");
        let mut image = crate::testing::qemu::tests::running_on_a_stand_in(run.path(), serial);
        let links = Conditions::default();
        let mut machines = super::Machines {
            image: &mut image,
            cards: 1,
            prober: None,
            dialled: &[],
            member: None,
            failover: None,
            links: &links,
            claims: "",
        };
        let asked = machines.lines();
        assert_eq!(asked.image.said().expect("said"), said);
        assert!(asked.prober.is_none());
        assert!(asked.dialled.is_empty());
        let refused = machines
            .disturbed(Disturbance::Dhcp, &Held::derived("", "", ""))
            .expect_err("no prober serves the world");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "no prober serves the world it would take away"
        );
    }

    #[test]
    fn a_round_asked_again_without_a_prober_is_the_image_s_alone() {
        // Technique: partition -- no prober, and no name the prober held
        // to ask the image after a reload. Oracle: what held of the
        // image's round, as the disturbing run's rule reads it.
        let mut image = Scripted::saying(&[]);
        let again = super::asked_again(
            "TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD failed ntp:synchronised [time.servers:2]\tno answer\n",
            (&mut image, None),
            (&[], RELOADED),
        )
        .expect("asked again");
        assert_eq!(
            super::held_in(&again).keys().collect::<Vec<_>>(),
            ["dns:asks/lan"]
        );
        assert!(image.done.is_empty(), "{:?}", image.done);
    }

    /// A claims file of a lease's name kept while the machine reloads its
    /// resolver.
    const RELOADED: &str = "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp:14\t\
                            names-reloaded\tlan\tatomos-reloaded.lan.example.org\t\
                            02:00:00:00:4e:06\n";

    #[test]
    fn the_round_after_a_disturbance_asks_the_prober_and_then_the_name_kept_of_the_image() {
        // Requirement: networks:lease_names_reloaded (decision 0076) after
        // each disturbance -- the image's round, then the prober's, then
        // each lease's name the prober held asked of the image after its
        // reload, a name lost said as the prober's failure after its round.
        // Technique: scenario with a scripted image and prober. Oracle:
        // docs/boot/testd.md, `ask` and `reloaded`; the prober's answer
        // lines.
        let round = "TESTD ok dns:asks/lan [networks.role:4]\nTESTD summary 1\n";
        let mut image = Scripted::saying(&[
            "TESTD reloaded atomos-reloaded.lan.example.org\tanswered with nothing",
        ]);
        let mut prober = Scripted::saying(&[
            "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n\
             TESTD probed summary 1 answered, 0 failed\n",
        ]);
        let again = super::asked_again(round, (&mut image, Some(&mut prober)), (&[], RELOADED))
            .expect("asked again");
        assert_eq!(
            again,
            format!(
                "{round}TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n\
                 TESTD probed summary 1 answered, 0 failed\n\
                 TESTD probed failed networks:lease_names_reloaded/lan [networks.dhcp:14]\tthe \
                 name is not answered as before once the machine reloaded its resolver: answered \
                 with nothing\n"
            )
        );
        assert_eq!(prober.done, ["ask"]);
        assert_eq!(image.done, ["reloaded atomos-reloaded.lan.example.org"]);
        // The name lost is lost again, as the run's rule reads the round.
        let held = Held::of(
            round,
            "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n",
            "",
        );
        assert_eq!(
            super::lost(&held, &again),
            [(
                "networks:lease_names_reloaded/lan".to_owned(),
                "networks.dhcp:14".to_owned()
            )]
        );
    }

    /// The image's round after a disturbance, its name's claim held, as its
    /// daemon says it.
    const ROUND: &str = "TESTD ok dns:asks/lan [networks.role:4]\n\
                         TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";

    /// The prober's round, the lease's name it keeps held.
    const PROBED: &str = "TESTD probed ok networks:lease_names_reloaded/lan [networks.dhcp:14]\n\
                          TESTD probed summary 1 answered, 0 failed\n";

    /// What a disturbance comes to on `image` and `prober`, both
    /// scripted, a card each and nothing dialled, held to what held first
    /// in [`ROUND`] and, where there is a prober, [`PROBED`].
    fn disturbed_once(
        what: Disturbance,
        (image, prober): (&mut Scripted, Option<&mut Scripted>),
    ) -> Result<Disturbed, anyhow::Error> {
        let links = super::super::impairment::Conditions::default();
        // Without a prober the image's claims alone held first.
        let held_first = if prober.is_some() { PROBED } else { "" };
        let mut machines = super::Machines {
            image,
            cards: 1,
            prober: prober.map(|prober| prober as &mut dyn super::Asked),
            dialled: &[],
            member: None,
            failover: None,
            links: &links,
            claims: RELOADED,
        };
        super::once(what, &mut machines, &Held::of(ROUND, held_first, RELOADED))
    }

    #[test]
    fn a_reboot_is_followed_by_both_rounds_and_the_name_kept_asked_after_the_reload() {
        // Requirement: Q-265's reboot, and networks:lease_names_reloaded
        // after each disturbance (decision 0076) -- the machine started
        // again in place, its round waited for to its summary, a reboot it
        // asks for ending it again after; the prober's round asked; the
        // name the prober holds asked of the machine after its reload.
        // Technique: scenario with a scripted image and prober, the order
        // of what each was told and what was done to the image. Oracle:
        // docs/boot/testd.md, `reboot`, `ask` and `reloaded`.
        let mut image = Scripted::saying(&[
            &format!("TESTD rebooting\n[ 2.0] booted\n{ROUND}"),
            "TESTD reloaded atomos-reloaded.lan.example.org",
        ]);
        let mut prober = Scripted::saying(&[PROBED]);
        let came =
            disturbed_once(Disturbance::Reboot, (&mut image, Some(&mut prober))).expect("rebooted");
        assert!(came.recovered(), "{came:?}");
        assert_eq!(
            image.done,
            [
                "reboots in place: true",
                "reboot",
                "reboots in place: false",
                "reloaded atomos-reloaded.lan.example.org"
            ]
        );
        assert_eq!(prober.done, ["ask"]);
        assert!(came.said.starts_with("TESTD rebooting\n"), "{}", came.said);
        assert!(came.said.ends_with(PROBED), "{}", came.said);
        // The name lost with the reload after a reset: lost again.
        let mut image = Scripted::saying(&[
            &format!("[ 2.0] booted\n{ROUND}"),
            "TESTD reloaded atomos-reloaded.lan.example.org\tanswered with nothing",
        ]);
        let mut prober = Scripted::saying(&[PROBED]);
        let came =
            disturbed_once(Disturbance::Reset, (&mut image, Some(&mut prober))).expect("reset");
        assert_eq!(
            came.lost,
            [(
                "networks:lease_names_reloaded/lan".to_owned(),
                "networks.dhcp:14".to_owned()
            )]
        );
        assert_eq!(
            image.done[..3],
            ["reboots in place: true", "reset", "reboots in place: false"]
        );
    }

    #[test]
    fn each_disturbance_the_image_answers_alone_is_done_and_its_round_waited_for() {
        // Requirement: Q-265, Q-272, M0.138 -- the cables pulled and
        // plugged, the long run, the air, the disk, and the world's DHCP
        // taken away, each followed by the machine's round; what a
        // disturbance cannot be done to fails it, named. Technique:
        // partition of the disturbances, scripted machines. Oracle:
        // docs/boot/testd.md, the lines of each.
        let mut image = Scripted::saying(&[ROUND]);
        let came = disturbed_once(Disturbance::Cables, (&mut image, None)).expect("unplugged");
        assert!(came.recovered(), "{came:?}");
        // The cables' round is no boot's: no reboot was asked to end it.
        assert_eq!(image.done, ["card0 out", "card0 in", "ask"]);
        assert_eq!(image.passed, super::super::failing_over::PULLED);

        let mut image = Scripted::saying(&["TESTD sampling every 600 s", LASTING, ROUND]);
        let came = disturbed_once(Disturbance::Time, (&mut image, None)).expect("lived");
        assert_eq!(came.endured.map(|endured| endured.counted.lasting), Some(6));
        assert_eq!(image.passed, super::LIVED);

        let mut image = Scripted::saying(&["TESTD air off", "TESTD air on", ROUND]);
        disturbed_once(Disturbance::Air, (&mut image, None)).expect("off the air and on");
        assert_eq!(image.passed, super::SILENT);

        let mut image = Scripted::saying(&["TESTD full upper 1\nTESTD full done", ROUND]);
        let came = disturbed_once(Disturbance::Disk, (&mut image, None)).expect("filled");
        assert_eq!(came.took.as_deref(), Some("filled: upper"));

        let mut image =
            Scripted::saying(&[ROUND, "TESTD reloaded atomos-reloaded.lan.example.org"]);
        let mut prober =
            Scripted::saying(&["TESTD probed gone dhcp", "TESTD probed back dhcp", PROBED]);
        let came = disturbed_once(Disturbance::Dhcp, (&mut image, Some(&mut prober)))
            .expect("the world's DHCP away and back");
        assert!(came.recovered(), "{came:?}");
        assert_eq!(prober.done, ["gone dhcp", "back dhcp", "ask"]);

        // Nothing dialled: the line is dead its while all the same, and the
        // round asked.
        let mut image = Scripted::saying(&[ROUND]);
        disturbed_once(Disturbance::Provider, (&mut image, None)).expect("hung up");
        assert_eq!(image.passed, super::DEAD);
        assert_eq!(image.done, ["ask", "reboots in place: false"]);

        for (what, why) in [
            (
                Disturbance::Member,
                "no member of its cluster is booted beside it",
            ),
            (Disturbance::Uplink, "no ways out to fail one of"),
        ] {
            let mut image = Scripted::saying(&[]);
            let refused = disturbed_once(what, (&mut image, None)).expect_err("not to be done");
            assert_eq!(refused.to_string(), why);
        }
        // A machine whose round does not come is no recovery.
        let mut silent = Scripted::saying(&[]);
        let unanswered =
            disturbed_once(Disturbance::Reboot, (&mut silent, None)).expect_err("no round");
        assert_eq!(
            unanswered.to_string(),
            "every claim answered again: not said"
        );
    }

    #[test]
    fn each_disturbance_chosen_is_done_in_turn_a_step_of_the_run_each() {
        // Requirement: Q-265 -- each disturbance chosen done one after the
        // other, each followed by its round, a degraded link's rounds asked
        // while it is degraded. Technique: two disturbances of a scripted
        // machine. Oracle: the order of what was done to it.
        let links = super::super::impairment::Conditions::default();
        let mut image = Scripted::saying(&[ROUND, ROUND, ROUND]);
        let mut machines = super::Machines {
            image: &mut image,
            cards: 1,
            prober: None,
            dialled: &[],
            member: None,
            failover: None,
            links: &links,
            claims: RELOADED,
        };
        let came = super::disturbed(
            &atomos_output::Output::new(false),
            "gw",
            &mut machines,
            &Held::of(ROUND, "", RELOADED),
            &[
                Disturbance::Degraded(Impairment::DELAY),
                Disturbance::Cables,
            ],
        )
        .expect("disturbed");
        assert_eq!(came.len(), 2);
        assert!(came.iter().all(Disturbed::recovered), "{came:?}");
        assert_eq!(image.done, ["ask", "ask", "card0 out", "card0 in", "ask"]);
    }

    #[test]
    fn the_world_s_dhcp_or_resolvers_are_taken_away_their_while_and_given_back() {
        // Requirement: Q-265's outages of the world -- DHCP away longer than
        // a lease, the resolvers a while -- and back; a prober that could
        // not, or none at all, fails the disturbance. Technique: partition
        // of the two services and of the prober's answers. Oracle:
        // docs/boot/testd.md, `gone` and `back`.
        let mut prober = Scripted::saying(&["TESTD probed gone dhcp", "TESTD probed back dhcp"])
            .within(|_| super::A_TEST);
        super::served_away(Disturbance::Dhcp, Some(&mut prober)).expect("taken away and back");
        assert_eq!(prober.done, ["gone dhcp", "back dhcp"]);
        assert_eq!(prober.passed, super::LEASELESS);
        let mut prober = Scripted::saying(&["TESTD probed gone dns\tno resolver to stop"]);
        let refused = super::served_away(Disturbance::Dns, Some(&mut prober)).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the prober could not do gone dns: no resolver to stop"
        );
        assert_eq!(prober.passed, Duration::ZERO);
        let none = super::served_away(Disturbance::Dns, None).expect_err("no prober");
        assert_eq!(
            none.to_string(),
            "no prober serves the world it would take away"
        );
    }

    #[test]
    fn the_machine_s_access_points_are_put_off_the_air_and_on_it_again_or_say_why_not() {
        // Requirement: the air's disturbance -- the access points the
        // machine's daemon stands for off the air, and on it again.
        // Technique: partition -- done, done after the journal's stamp, and
        // refused with why. Oracle: docs/boot/testd.md, `air`.
        let mut image = Scripted::saying(&[
            "TESTD air off",
            "[ 3.2] atomos-testd[1]: TESTD air on",
            "TESTD air off\tno radio to take off the air",
        ])
        .within(|_| super::A_TEST);
        super::aired(&mut image, false).expect("off the air");
        super::aired(&mut image, true).expect("on it again");
        let refused = super::aired(&mut image, false).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "its access points could not be put off the air: no radio to take off the air"
        );
        assert_eq!(image.done, ["air off", "air on", "air off"]);
    }

    #[test]
    fn each_place_the_machine_writes_to_is_filled_as_its_daemon_says_since_the_disturbance() {
        // Requirement: Q-265 -- every place filled and emptied, each pool
        // whose room claim held among them. Technique: a scripted daemon's
        // lines after a mark. Oracle: docs/boot/testd.md, `full`.
        let held = BTreeMap::from([("storage:room/data".to_owned(), "storage:3".to_owned())]);
        let mut image = Scripted::saying(&[
            "TESTD full upper 1073741824\nTESTD full pool data at /srv 1006632960\n\
             TESTD full done\n",
        ])
        .within(|_| super::FILLED);
        let from = super::Asked::said(&image).expect("said").len();
        assert_eq!(
            super::filled(&mut image, from, &held).expect("filled"),
            "filled: upper, pool data at /srv"
        );
        assert_eq!(image.done, ["full"]);
    }

    #[test]
    fn the_prober_is_told_where_the_machine_is_only_after_a_disturbance_that_dials_again() {
        // Requirement: a session dialled again after a provider's hang-up,
        // a reset or a reboot is followed by the prober before the round;
        // after any other, or with no prober, nothing is told. Technique:
        // partition of the disturbances. Oracle: the rule of `told_early`.
        for what in [Disturbance::Provider, Disturbance::Time] {
            let (mut image, mut prober) = (Scripted::saying(&[]), Scripted::saying(&[]));
            super::told_early(what, (&mut image, Some(&mut prober)), &[], &[]).expect("told early");
            assert!(prober.done.is_empty(), "{what:?}: {:?}", prober.done);
        }
        let mut image = Scripted::saying(&[]);
        super::told_early(Disturbance::Reset, (&mut image, None), &[], &[]).expect("no prober");
        assert!(image.done.is_empty(), "{:?}", image.done);
    }
}
