// SPDX-License-Identifier: Apache-2.0

//! The disturbed world (Q-148, Q-187): what is done to a machine once every
//! claim about it held -- every wired segment it is on delayed, and then lossy,
//! every claim of both machines asked while it is and again once it is
//! clear, beside each other (M3.175, M3.197), its cables pulled out and
//! plugged back, its
//! provider hanging up on a line gone dead, the access points of its WLANs
//! off the air, DHCP and the world's resolvers gone for a while, its
//! leases answered with routes aimed past its tunnels (attack-r7-1) and,
//! on a network that is no way out, with routes that would make it one
//! (finding acts-r5-1), its
//! writable layer and each pool filled until a write is refused and emptied
//! again (Q-265), another member of its cluster gone a while, its start
//! with every other member gone (decision 0148), its reset button
//! pressed, a clean reboot -- each
//! followed by a round of every claim on both machines, which has to hold
//! again as it held before. Every disturbance by default where the machine
//! depends on what it disturbs; an option leaves out one, or all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Duration;

use anyhow::Error;
use atomos_monotonic::{Clock, Monotonic};
use atomos_output::{Concluded, Output, Summary};
use atomos_provider_simulator::Concentrator;
use atomos_test_world::answer::{ALONE_STATES, CARRIERS, LEASE, PLAIN, Speaker};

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
    /// The DHCP server of every network it joins by DHCP answering its
    /// lease with routes aimed at what its tunnels carry, through the
    /// prober (attack-r7-1, CVE-2024-3661): by option 121 alone, by
    /// option 249 alone, and by option 33 beside the router of option 3,
    /// in turn -- every claim asked under each once the machine renewed
    /// its lease, a claim that held before and not under one lost --; then
    /// by option 121 again, each tunnel taken down a while, what it carries
    /// to be refused on every other way out, and brought up; then the
    /// answer it gave before, and every claim asked again. The server of a
    /// network it joins by DHCP that is no way out answers the hostile set
    /// there by each option in turn, every claim asked under each; then the
    /// site's routes alone, under which develop's form leaves the network's
    /// claim standing; then, by option 121 again, the study leasewayout's
    /// breakers: R0 taken away, and the range's rule.
    Routes,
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
    /// Started again with every other member of its cluster booted beside
    /// it gone -- each stopped where it is -- so that its start finds no
    /// quorum (decision 0148, amended 2026-12-27): the start reaches its
    /// targets and serves the base, every claim that is not the cluster's
    /// held, while k3s waits; one member back, k3s is ready within
    /// [`JOINED`]; every member back, the quorum whole and every claim held
    /// again.
    Alone,
}

impl Disturbance {
    /// Every disturbance, in the order they are done: what the world does to
    /// the machine before what is done to the machine itself, whose boot
    /// asks once more whether it came back from them.
    const ALL: [Self; 15] = [
        Self::Time,
        Self::Degraded(Impairment::DELAY),
        Self::Degraded(Impairment::LOSS),
        Self::Cables,
        Self::Provider,
        Self::Air,
        Self::Uplink,
        Self::Dhcp,
        Self::Routes,
        Self::Dns,
        Self::Disk,
        Self::Member,
        Self::Alone,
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
        matches!(self, Self::Reset | Self::Reboot | Self::Alone)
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
            // Only where a tunnel carries something a server's routes could
            // be aimed at, or a network that is no way out has a server
            // whose routes could make it one.
            Self::Routes => world.leases && (world.carries || world.aside),
            Self::Dns => world.resolves,
            Self::Member => world.member,
            // Only where every other member can be stopped: one left
            // running keeps a quorum, and the start is not alone.
            Self::Alone => world.alone,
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
            Self::Routes => LeftOut::Routes,
            Self::Dns => LeftOut::Dns,
            Self::Disk => LeftOut::Disk,
            Self::Reset => LeftOut::Reset,
            Self::Reboot => LeftOut::Reboot,
            Self::Member => LeftOut::Member,
            Self::Alone => LeftOut::Alone,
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
            Self::Routes => {
                "Answer its leases with routes aimed past its tunnels, and on networks that are no \
                 way out with routes that would make them one, by option 121, 249 and 33 in turn, \
                 ask every claim under each and each link's route under develop's form, take each \
                 tunnel down and up and let each link's other end in from more under 121, lay \
                 develop's form under a site's routes alone and take each rule of a network that \
                 is no way out away, answer as before, and ask every claim again"
            }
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
            Self::Alone => {
                "Start it again with every other member of its cluster gone, see k3s wait and join \
                 as one comes back, and ask every claim again"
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
            Self::Routes => "its leases answered with hostile routes".to_owned(),
            Self::Dns => "the world's resolvers gone".to_owned(),
            Self::Disk => "its writable layer and each pool filled and emptied".to_owned(),
            Self::Reset => "its reset button pressed".to_owned(),
            Self::Reboot => "rebooted".to_owned(),
            Self::Member => "a member of its cluster gone".to_owned(),
            Self::Alone => "started with its cluster's other members gone".to_owned(),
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
}

impl Disturbed {
    /// Whether every claim held meanwhile, where it was asked, and again.
    pub(crate) fn recovered(&self) -> bool {
        self.lost.is_empty()
            && self
                .meanwhile
                .as_ref()
                .is_none_or(|meanwhile| meanwhile.lost.is_empty())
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
    /// The prober's claims that held, by their ids: what it asks from a
    /// network, never the image's daemon.
    probed: BTreeSet<String>,
}

impl Held {
    /// What held of `image`'s first round -- what its daemon said -- and of
    /// the prober's, `probed`, with the attacks among the image's claims,
    /// `claims`.
    pub(crate) fn of(image: &str, probed: &str, claims: &str) -> Self {
        let mut every = report::held(image, Speaker::Machine);
        let by_the_prober = report::held(probed, Speaker::Prober);
        let probed = by_the_prober.keys().cloned().collect();
        every.extend(by_the_prober);
        Self {
            every,
            tests: report::left_to_the_prober(image),
            attacks: report::attacks(claims),
            probed,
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
            mut every,
            attacks,
            mut probed,
            ..
        } = Self::of(image, probed, claims);
        every.retain(|id, _| !report::operators(id));
        probed.retain(|id| !report::operators(id));
        Self {
            every,
            tests: Vec::new(),
            attacks,
            probed,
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

/// The machines as they run, how many cards the image has, and the
/// providers it dials, each with the network it is in front of.
pub(crate) struct Machines<'a> {
    pub(crate) image: &'a mut Running,
    pub(crate) cards: usize,
    pub(crate) prober: Option<&'a mut Running>,
    pub(crate) dialled: &'a [(&'a str, &'a Concentrator)],
    /// The other members of its cluster booted beside it, where it is one:
    /// the first taken away a while, every one gone at its start alone.
    pub(crate) members: &'a [Running],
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

/// The long run: `image` left to itself for [`LIVED`], and then asked every
/// claim again -- the world keeping its clock all along, as the prober
/// keeps the machine's time on the virtual clock (decision 0132).
fn lived(image: &mut Running) -> Result<(), Error> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the long run itself: the machine left to itself for LIVED, the time that passes \
                  being the disturbance, which no event ends"
    )]
    std::thread::sleep(LIVED);
    image.tell("ask")
}

/// Another member of its cluster, `member`, stopped where it is and gone
/// [`GONE`], every claim asked after: brought back once they were answered
/// ([`once`]).
fn member_stopped(member: Option<&Running>) -> Result<(), Error> {
    let member =
        member.ok_or_else(|| anyhow::anyhow!("no member of its cluster is booted beside it"))?;
    member.paused(true)?;
    #[expect(clippy::disallowed_methods, reason = "the member is gone this while")]
    std::thread::sleep(GONE);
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
    match what {
        // A degraded link: every claim of both machines asked while it is,
        // and again once it is clear.
        Disturbance::Degraded(impairment) => {
            let (links, claims, dialled) = (machines.links, machines.claims, machines.dialled);
            return degraded(
                impairment,
                (&mut *image as &mut dyn Asked, probing(&mut machines.prober)),
                dialled,
                (links, claims),
                held,
            )
            .map(|came| came.of(what));
        }
        // Its leases answered with routes aimed past its tunnels: every
        // claim of both machines asked under each, and again once they
        // are answered as before.
        Disturbance::Routes => {
            let dialled = machines.dialled;
            return routed(
                (&mut *image as &mut dyn Asked, probing(&mut machines.prober)),
                dialled,
                held,
            );
        }
        // Its start with every other member gone: rounds of its own, while
        // they are and once they are back.
        Disturbance::Alone => return alone(machines, held),
        Disturbance::Time => lived(image)?,
        Disturbance::Uplink => {
            took = Some(failing_over::failed_over(
                image,
                machines.failover.as_ref(),
                &held.every,
            )?);
        }
        Disturbance::Cables => failing_over::unplugged(image, machines.cards)?,
        Disturbance::Provider => {
            hung_up(machines.dialled);
            image.tell("ask")?;
        }
        Disturbance::Air => {
            aired(image, false)?;
            #[expect(clippy::disallowed_methods, reason = "the outage is this while")]
            std::thread::sleep(SILENT);
            aired(image, true)?;
            image.tell("ask")?;
        }
        Disturbance::Dhcp | Disturbance::Dns => {
            served_away(what, machines.prober.as_deref_mut())?;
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
            member_stopped(machines.members.first())?;
            image.tell("ask")?;
        }
    }
    told_early(
        what,
        image,
        probing(&mut machines.prober),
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
    member_back(what, machines.members.first(), image)?;
    let round = said.get(from..).unwrap_or_default();
    let again = asked_again(round, probing(&mut machines.prober), machines.dialled)?;
    Ok(Disturbed {
        what,
        lost: lost(held, &again),
        meanwhile: None,
        took,
        said: again,
    })
}

/// How long the image's daemon is given to say k3s started once a member
/// of its cluster is back and the start's round is answered ([`alone`]):
/// as long as it waits for it ([`atomos_test_world::answer::VOTER_WAITED`],
/// as a claim that takes the voter waits for the quorum), and half a
/// minute for its line -- k3s's start from etcd's data took 8 to 54 s in
/// the cluster's QEMU runs of block k3sordered. The round, up to
/// [`RECOVERING`], runs beside k3s's start: k3s is held to have started by
/// its end or within this after it, and the summary says how long after
/// the member was back it had, at most.
const JOINED: Duration = WHOLE_AGAIN;

/// The image started again with every other member of its cluster booted
/// beside it gone -- each stopped where it is -- and the rounds of that:
/// before any claim, its own targets reached and k3s waiting, as its daemon
/// says it first ([`ALONE_STATES`]); one member back, the start's round
/// answered to its end, the prober's too -- every claim that held before
/// holding but its cluster's ([`alone_judged`]), a claim that waits for the
/// cluster (an update's writer, after the turn's rejoin, after k3s)
/// answered once k3s is -- and k3s started by then or within [`JOINED`]
/// after; every member back, the
/// quorum whole again ([`whole_again`]) and every claim held again. Every
/// member goes on whatever came of it, so that none is left stopped for
/// what is done next.
fn alone(machines: &mut Machines<'_>, held: &Held) -> Result<Disturbed, Error> {
    let origin = std::time::Instant::now();
    alone_by(
        (&mut *machines.image, probing(&mut machines.prober)),
        machines.dialled,
        machines.members,
        held,
        &mut || origin.elapsed(),
    )
}

/// A member of its cluster beside the image, as a start alone stops it
/// where it is and lets it run on: by its hypervisor
/// ([`Running::paused`]).
trait Pausing {
    /// Stop it where it is, or let it run on from there.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    fn paused(&self, paused: bool) -> Result<(), Error>;
}

/// A member under QEMU, as a start alone stops it.
impl Pausing for Running {
    fn paused(&self, paused: bool) -> Result<(), Error> {
        Running::paused(self, paused)
    }
}

/// The image, as a start alone starts it again: a reboot it asks for
/// started again in place by its hypervisor, or ending it, as it does
/// unless told ([`Running::reboots_in_place`]).
trait Rebooting {
    /// Have a reboot it asks for start it again in place, or end it.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    fn reboots_in_place(&self, in_place: bool) -> Result<(), Error>;
}

/// The image under QEMU, as a start alone starts it again.
impl Rebooting for Running {
    fn reboots_in_place(&self, in_place: bool) -> Result<(), Error> {
        Running::reboots_in_place(self, in_place)
    }
}

/// [`alone`], of the image and the prober, where there is one, across the
/// networks `dialled`, and of the other `members` of its cluster: its time
/// read by `now`, how long since an origin of its own.
fn alone_by<I: Asked + Rebooting, M: Pausing>(
    machines: (&mut I, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    members: &[M],
    held: &Held,
    now: &mut dyn FnMut() -> Duration,
) -> Result<Disturbed, Error> {
    let stopped = members_stopped(members);
    let came = stopped.and_then(|()| alone_and_joined(machines, dialled, members, held, now));
    let going_on = members.iter().try_for_each(|member| member.paused(false));
    let came = came?;
    going_on?;
    Ok(came)
}

/// Every one of `members` stopped where it is: none where there is none.
fn members_stopped<M: Pausing>(members: &[M]) -> Result<(), Error> {
    if members.is_empty() {
        anyhow::bail!("no member of its cluster is booted beside it");
    }
    members.iter().try_for_each(|member| member.paused(true))
}

/// The rounds of [`alone`], its members stopped: the start, the first
/// member back, and every one.
fn alone_and_joined<I: Asked + Rebooting, M: Pausing>(
    (image, mut prober): (&mut I, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    members: &[M],
    held: &Held,
    now: &mut dyn FnMut() -> Duration,
) -> Result<Disturbed, Error> {
    let from = image.said()?.len();
    let before: Vec<_> = dialled
        .iter()
        .map(|(_, provider)| provider.machine_at())
        .collect();
    image.reboots_in_place(true)?;
    let told = image.told(atomos_test_world::answer::ALONE, A_TEST, &|line| {
        line.contains("TESTD rebooting") || line.contains("TESTD alone failed")
    })?;
    if let Some((_, why)) = told.split_once("TESTD alone failed") {
        anyhow::bail!(
            "its next start could not be marked as alone: {}",
            why.trim()
        );
    }
    told_early(
        Disturbance::Alone,
        &mut *image,
        prober
            .as_mut()
            .map(|prober| &mut **prober as &mut dyn Asked),
        dialled,
        &before,
    )?;
    said_alone(&mut *image, from)?;
    // One member back: k3s's start waited for, a quorum of two again, and
    // the start's round answered to its end.
    let (first, others) = members
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("no member of its cluster is booted beside it"))?;
    first.paused(false)?;
    let back = now();
    let said = image.until(
        "every claim answered at its start alone",
        RECOVERING,
        &|said| {
            said.get(from..)
                .is_some_and(|since| report::summed_up(since, "TESTD "))
        },
    )?;
    image.reboots_in_place(false)?;
    let round = asked_again(
        said.get(from..).unwrap_or_default(),
        prober
            .as_mut()
            .map(|prober| &mut **prober as &mut dyn Asked),
        dialled,
    )?;
    let (lost_alone, left) = alone_judged(held, &round);
    let k3s = atomos_config::project::K3S_UNIT;
    let answer = image.told(
        &format!("{} {k3s}", atomos_test_world::answer::READY),
        JOINED,
        &|line| report::done(line, atomos_test_world::answer::READY, k3s).is_some(),
    )?;
    if let Some(Err(why)) = report::done(&answer, atomos_test_world::answer::READY, k3s) {
        anyhow::bail!("{k3s} did not start once a member of its cluster was back: {why}");
    }
    let joined = now().saturating_sub(back);
    let state = state(&mut *image, k3s)?;
    if state != "active" {
        anyhow::bail!("{k3s} was {state} once it started, not active");
    }
    // Every member back: the quorum whole, and every claim asked again.
    others.iter().try_for_each(|member| member.paused(false))?;
    whole_again(&mut *image)?;
    let again = asked_beside(
        &mut *image,
        prober,
        (dialled, &held.tests),
        ("again", RECOVERING),
    )?;
    // Each claim lost once, whether alone, again, or both.
    let mut either: BTreeMap<String, String> = lost_alone.into_iter().collect();
    either.extend(lost(held, &again));
    Ok(Disturbed {
        what: Disturbance::Alone,
        lost: either.into_iter().collect(),
        meanwhile: None,
        took: Some(format!(
            "{left} of its cluster's claims left while alone; {k3s} waited, and had started {} s \
             after a member was back, by the end of the start's round or after it",
            joined.as_secs()
        )),
        said: again,
    })
}

/// What the image's daemon said at its start alone, from `from` of all it
/// said: before any claim, its own targets reached and k3s waiting
/// ([`ALONE_STATES`]) -- said first, as its round may wait for the cluster
/// (an update's writer waits for the turn's rejoin, which waits for k3s),
/// and its line is served only after the round.
///
/// # Errors
///
/// Where it did not say so within [`RECOVERING`], said it was not alone,
/// or a unit was not in its state.
fn said_alone(image: &mut dyn Asked, from: usize) -> Result<(), Error> {
    let started = image.until(
        "its start alone said its targets and k3s",
        RECOVERING,
        &|said| {
            said.get(from..).is_some_and(|since| {
                ALONE_STATES
                    .iter()
                    .all(|(unit, _)| stated_in(since, unit).is_some())
            })
        },
    )?;
    let start = started.get(from..).unwrap_or_default().to_owned();
    if !report::started_alone(&start) {
        anyhow::bail!(
            "its start did not say it was alone: {}",
            alone_unread(&start).map_or_else(
                || "the daemon said nothing of it".to_owned(),
                |why| format!("its mark could not be read: {why}")
            )
        );
    }
    for (unit, expected) in ALONE_STATES {
        match stated_in(&start, unit) {
            Some(Ok(state)) if state == expected => {}
            Some(Ok(state)) => {
                anyhow::bail!("at its start alone {unit} was {state}, not {expected}")
            }
            Some(Err(why)) => {
                anyhow::bail!("at its start alone {unit}'s state was not read: {why}")
            }
            None => anyhow::bail!("at its start alone its daemon said no state of {unit}"),
        }
    }
    Ok(())
}

/// Why the image's daemon could not read its start's mark, where it said
/// so: `TESTD alone unread`, and after a tab why (`atomos-testd`, the
/// command `alone`'s answer at a start).
fn alone_unread(said: &str) -> Option<&str> {
    said.lines().find_map(|line| {
        line.split_once("TESTD alone unread\t")
            .map(|(_, why)| why.trim_end_matches('\r'))
    })
}

/// The claims of `held` -- each that held in the first round -- that did
/// not hold at a start alone, `said`, each with where it was written; and
/// how many of its cluster's were left, which are not lost: those the
/// daemon said it leaves ([`report::left_to_the_cluster`]), and those no
/// start alone can hold, k3s's own (`k3s:`) and each the prober asks of
/// the cluster's declaration ([`of_the_cluster`]), from a network. The
/// daemon's other claims of that declaration -- the kernel's settings for
/// the kubelet, its forwarding -- need no other member, and are held.
fn alone_judged(held: &Held, said: &str) -> (Vec<(String, String)>, usize) {
    let left = report::left_to_the_cluster(said);
    let (clusters, lost): (Vec<_>, Vec<_>) =
        lost(held, said).into_iter().partition(|(id, origin)| {
            left.contains(id)
                || id.starts_with("k3s:")
                || (held.probed.contains(id) && of_the_cluster(origin))
        });
    (lost, clusters.len())
}

/// Whether a claim written at `origin` -- in the project's file, which is
/// said before the field -- is of the cluster's declaration,
/// `sites.cluster` or a field within it.
fn of_the_cluster(origin: &str) -> bool {
    let field = origin
        .strip_prefix(atomos_config::project::FILE)
        .and_then(|after| after.strip_prefix(": "))
        .unwrap_or(origin);
    field
        .strip_prefix("sites.cluster")
        .is_some_and(|rest| rest.starts_with(['.', ':']))
}

/// What `unit`'s state is as `said` -- what the image's daemon said -- says
/// it on a line of its own, the first: none where it says none.
fn stated_in<'s>(said: &'s str, unit: &str) -> Option<Result<&'s str, &'s str>> {
    said.lines().find_map(|line| report::state_of(line, unit))
}

/// What `unit`'s state is, as `image`'s daemon says it on its line.
///
/// # Errors
///
/// Where the daemon said nothing in time, or could not read it.
fn state(image: &mut dyn Asked, unit: &str) -> Result<String, Error> {
    let answer = image.told(
        &format!("{} {unit}", atomos_test_world::answer::STATE),
        A_TEST,
        &|line| report::state_of(line, unit).is_some(),
    )?;
    match report::state_of(&answer, unit) {
        Some(Ok(state)) => Ok(state.to_owned()),
        Some(Err(why)) => anyhow::bail!("{unit}'s state was not read: {why}"),
        None => anyhow::bail!("its daemon said no state of {unit}"),
    }
}

/// What both machines said of a round: the image's `round` -- what it said
/// of it, to its summary -- and the prober's round after it, asked now,
/// with the operator's own tests the prober asks, once each again.
fn asked_again(
    round: &str,
    prober: Option<&mut dyn Asked>,
    dialled: &[(&str, &Concentrator)],
) -> Result<String, Error> {
    let mut said = round.to_owned();
    said.push_str(&asked_across(
        prober,
        dialled,
        &report::left_to_the_prober(round),
        ("again", RECOVERING),
    )?);
    Ok(said)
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

/// The prober, where there is one, as a round asks it.
fn probing<'m>(prober: &'m mut Option<&mut Running>) -> Option<&'m mut dyn Asked> {
    prober.as_deref_mut().map(|prober| prober as &mut dyn Asked)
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
    image: &mut Running,
    from: usize,
    held: &BTreeMap<String, String>,
) -> Result<String, Error> {
    let line = image.told("full", FILLED, |line| line.contains("TESTD full done"))?;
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

/// The steps the daemon says of each pool it fills, `TESTD full <step>
/// <pool>`, in their order (docs/boot/testd.md, `full`; Q-296): its room
/// watch failing with its warning while the pool is full, the pool emptied
/// and settled, and the watch passing again.
const STEPS: [&str; 3] = ["watched", EMPTIED, "again"];

/// The step of a pool emptied and settled ([`STEPS`]): judged of every pool
/// the daemon fills, as a pool that did not settle refuses its next write.
const EMPTIED: &str = "emptied";

/// A step the daemon said, `watched data` or `again data<TAB>why`, after
/// `TESTD full `: its word ([`STEPS`]), the pool, and whether it held.
fn step_of(after: &str) -> Option<(&str, &str, bool)> {
    let (said, held) = after
        .split_once('\t')
        .map_or((after, true), |(said, _)| (said, false));
    said.split_once(' ')
        .filter(|(word, _)| STEPS.contains(word))
        .map(|(word, pool)| (word, pool, held))
}

/// Nothing `said` that `is`, or `what` refused with each such line, its
/// why after a colon.
fn none_of(said: &[&str], is: impl Fn(&str) -> bool, what: &str) -> Result<(), Error> {
    let found: Vec<&str> = said.iter().copied().filter(|after| is(after)).collect();
    if found.is_empty() {
        return Ok(());
    }
    anyhow::bail!("{what}: {}", found.join("; ").replace('\t', ": "))
}

/// The places the daemon said in `since` it filled, and the pools whose
/// room it watched full and again once emptied, `filled: upper, pool data
/// at /srv; room watch warned full and passed emptied: data` -- or, where
/// it could not fill one, why after the place; and where a step of the
/// watch of one of `pools` did not hold, why after the step: each that did
/// not says so after a tab. And each of `pools` among them, filled and
/// watched: a pool the daemon said nothing of was never full, and one
/// without its steps never watched. `pools` are those whose room was
/// claimed and held before: another pool's watch is not judged -- one
/// already past nine tenths, whose watch cannot pass again once emptied --
/// but whether it settled is, of every pool ([`EMPTIED`]).
fn each_filled(since: &str, pools: &[&str]) -> Result<String, Error> {
    let said: Vec<&str> = since
        .lines()
        .filter_map(|line| {
            line.split_once("TESTD full ")
                .map(|(_, after)| after.trim_end())
        })
        .filter(|after| *after != "done")
        .collect();
    none_of(
        &said,
        |after| step_of(after).is_none() && after.contains('\t'),
        "a place it writes to was not filled, or not seen full",
    )?;
    none_of(
        &said,
        |after| step_of(after).is_some_and(|(word, _, held)| !held && word == EMPTIED),
        "a pool it filled did not settle once it was emptied",
    )?;
    none_of(
        &said,
        |after| step_of(after).is_some_and(|(_, pool, held)| !held && pools.contains(&pool)),
        "a pool's room watch did not do as it should while the pool was full or once it was \
         emptied",
    )?;
    // Each once, though the console may carry a line twice: as the daemon
    // said it, and as the journal gives it back.
    let mut places: Vec<&str> = Vec::new();
    for place in said
        .iter()
        .filter(|after| step_of(after).is_none())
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
    let unwatched: Vec<&str> = pools
        .iter()
        .copied()
        .filter(|pool| {
            !STEPS.iter().all(|wanted| {
                said.iter()
                    .any(|after| step_of(after) == Some((*wanted, *pool, true)))
            })
        })
        .collect();
    if !unwatched.is_empty() {
        anyhow::bail!(
            "a pool's room watch was not run while it was full and again once it was emptied: {}",
            unwatched.join(", ")
        );
    }
    let filled = format!("filled: {}", places.join(", "));
    Ok(if pools.is_empty() {
        filled
    } else {
        format!(
            "{filled}; room watch warned full and passed emptied: {}",
            pools.join(", ")
        )
    })
}

/// How long the prober is given to answer the machine's lease with other
/// routes: its own wait for the machine to renew it, two minutes -- a lease
/// of a minute, renewed at its half, and the client's tries after --, and
/// half a minute for its line.
const LEASED: Duration = Duration::from_secs(150);

/// What the summary calls each lease the prober answers with routes, in the
/// order of [`CARRIERS`]: the option each is carried by.
const UNDER: [&str; 3] = [
    "option 121 alone",
    "option 249 alone",
    "option 33 beside option 3",
];

/// The machine's leases answered by the prober, where there is one, with
/// routes aimed at what its tunnels carry -- by each carrier in turn, every
/// claim of both `machines` asked under each once the machine renewed it
/// (attack-r7-1), and each tunnel taken down under option 121 a while
/// ([`under_each_lease`]) -- and then as before, whether a round under one
/// ended or not, and every claim asked again; once that renewed the plain
/// lease, develop's form laid under it, every link's route to hold. A
/// claim that held before and not under a lease is lost meanwhile; the
/// summary says how many under each.
fn routed(
    (image, prober): (&mut dyn Asked, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    held: &Held,
) -> Result<Disturbed, Error> {
    let prober =
        prober.ok_or_else(|| anyhow::anyhow!("no prober serves the world it would take away"))?;
    let asked = under_each_lease((&mut *image, &mut *prober), dialled, held).and_then(
        |(rounds, mut said)| {
            let aside = aside((&mut *image, &mut *prober), held)?;
            said.push_str(&aside.said);
            Ok((rounds, said, aside))
        },
    );
    let plain = leased(&mut *prober, PLAIN);
    let (mut rounds, mut said, aside) = asked?;
    plain?;
    let again = asked_beside(
        &mut *image,
        Some(prober),
        (dialled, &held.tests),
        ("again", RECOVERING),
    )?;
    // Once the machine renewed the plain lease -- the round asked under it
    // -- develop's form is laid under it too: with no route of the lease's
    // aimed past it, a link's route holds. A route of the hostile lease
    // still there would make that red the hostile lease's again: said so,
    // and develop's form not laid.
    let tabled = tabled(&held.every);
    if !tabled.is_empty() {
        rounds.push((
            PLAIN_FLATTENED,
            if aimed(&mut *image, &tabled)?.is_none() {
                vec![(
                    format!("{ROUTES_WORD} under {PLAIN_NAME}"),
                    STILL_AIMED.to_owned(),
                )]
            } else {
                flattened(image, &tabled, (PLAIN_NAME, false))?
            },
        ));
    }
    let mut meanwhile: BTreeMap<String, String> = BTreeMap::new();
    let mut took = Vec::with_capacity(rounds.len());
    for (name, under) in rounds {
        took.push(if under.is_empty() {
            format!("{name}: every claim held")
        } else {
            format!("{name}: {} did not hold", under.len())
        });
        meanwhile.extend(under);
    }
    took.extend(aside.took);
    meanwhile.extend(aside.lost);
    let lost = lost(held, &again);
    said.push_str(&again);
    Ok(Disturbed {
        what: Disturbance::Routes,
        lost,
        meanwhile: Some(Meanwhile {
            lost: meanwhile.into_iter().collect(),
            beyond: Vec::new(),
        }),
        took: Some(took.join("; ")),
        said,
    })
}

/// What was lost under each lease [`routed`] answers with routes, by what
/// the summary calls it, and what both machines said under them all.
type UnderEach = (Vec<(&'static str, Vec<(String, String)>)>, String);

/// Every claim of both `machines` asked under each lease the prober answers
/// with routes, once the machine renewed it; then, by option 121 again,
/// each tunnel whose route held taken down by that claim's breaker, the
/// claim that shows what it carries refused on every other way out asked
/// meanwhile, the tunnel brought up by the mender and every claim asked
/// again. What of `held` was lost under each, and what both said.
fn under_each_lease(
    (image, prober): (&mut dyn Asked, &mut dyn Asked),
    dialled: &[(&str, &Concentrator)],
    held: &Held,
) -> Result<UnderEach, Error> {
    let mut rounds = Vec::with_capacity(UNDER.len());
    let mut said = String::new();
    let tabled = tabled(&held.every);
    let [.., classful] = CARRIERS;
    for (carrier, name) in CARRIERS.into_iter().zip(UNDER) {
        leased(&mut *prober, carrier)?;
        let round = asked_beside(
            &mut *image,
            Some(&mut *prober as &mut dyn Asked),
            (dialled, &held.tests),
            (&format!("under {name}"), RECOVERING),
        )?;
        let mut lost_here = lost(held, &round);
        said.push_str(&round);
        if !tabled.is_empty() {
            // The lease's routes are there, aimed into what the links
            // carry; and develop's form laid on the machine loses each
            // link's route to them -- but to option 33's, which reach no
            // further than the link's own prefix and lose to its metric.
            if let Some(why) = aimed(&mut *image, &tabled)? {
                lost_here.push((format!("{ROUTES_WORD} under {name}"), why));
            }
            lost_here.extend(flattened(
                &mut *image,
                &tabled,
                (name, carrier != classful),
            )?);
        }
        rounds.push((name, lost_here));
    }
    let downs = taken_down(&held.every);
    if downs.is_empty() && !held.every.keys().any(|id| id.starts_with(WIDENED)) {
        return Ok((rounds, said));
    }
    // Still under a hostile lease, each tunnel taken down: what it carried
    // is the hostile routes' now, and the firewall's to refuse.
    let [classless, ..] = CARRIERS;
    leased(&mut *prober, classless)?;
    let mut lost_down = Vec::new();
    for (routed, sealed) in &downs {
        // A tunnel whose refusal no claim that held shows is not taken
        // down: its refusal is lost, said so.
        let Some(origin) = held.every.get(sealed) else {
            lost_down.push((sealed.clone(), UNSHOWN.to_owned()));
            continue;
        };
        let line = sealed_while_down(&mut *image, routed, sealed)?;
        if !report::held(&line, Speaker::Machine).contains_key(sealed) {
            lost_down.push((sealed.clone(), origin.clone()));
        }
        said.push_str(&line);
        said.push('\n');
    }
    lost_down.extend(widened(&mut *image, &held.every)?);
    let round = asked_beside(
        image,
        Some(prober),
        (dialled, &held.tests),
        (&format!("under {DOWN}"), RECOVERING),
    )?;
    lost_down.extend(lost(held, &round));
    rounds.push((DOWN, lost_down));
    said.push_str(&round);
    Ok((rounds, said))
}

/// Where a refusal no claim that held before shows is said to be from: the
/// tunnel is then not taken down, and the refusal is lost.
const UNSHOWN: &str = "no claim that held before shows it, and the tunnel was not taken down";

/// The start of the claims that a lease on a network that is no way out
/// answers for no more than it may (finding acts-r5-1), whose breaker lays
/// develop's form -- the network's table and rules taken away -- and whose
/// network the rest of the id names.
const ASIDE: &str = "networks:no_way_out/";

/// What the prober is told for the site's routes alone on a network that is
/// no way out (docs/boot/testd.md, `lease site`).
const SITE: &str = atomos_test_world::answer::SITE;

/// The address a lookup forwarded into the machine from a network that is
/// no way out is asked for: nobody's, the first of RFC 5737's -- what the
/// claim's own address only a default leads to is on a machine of no fixed
/// network there.
const NOBODYS: &str = "192.0.2.1";

/// What came of the networks that are no way out under [`routed`]: what
/// did not hold that is to, what each breaker made of each claim, and what
/// the image's daemon said.
#[derive(Debug, Default)]
struct Aside {
    lost: Vec<(String, String)>,
    took: Vec<String>,
    said: String,
}

/// The start of the id of the claim each network the machine serves has:
/// what a packet forwarded from it arrives on.
const SERVED: &str = "networks:served/";

/// Of the claims that held, `held`, each of a network the machine serves:
/// its id, and the network.
fn served_networks(held: &BTreeMap<String, String>) -> Vec<(String, String)> {
    held.keys()
        .filter_map(|id| Some((id.clone(), id.strip_prefix(SERVED)?.to_owned())))
        .collect()
}

/// Of the claims that held, `held`, each of a network that is no way out:
/// its id, and the network.
fn asides(held: &BTreeMap<String, String>) -> Vec<(String, String)> {
    held.keys()
        .filter_map(|id| Some((id.clone(), id.strip_prefix(ASIDE)?.to_owned())))
        .collect()
}

/// The claim `id` asked once of the image's daemon, its line kept in
/// `said`: whether it held, and how it came out -- the reason it failed by,
/// where it did.
fn asked_aside(
    image: &mut dyn Asked,
    id: &str,
    said: &mut String,
) -> Result<(bool, String), Error> {
    let line = image.told(&format!("ask {id}"), A_TEST, &|line| {
        report::answered(line, Speaker::Machine).is_some_and(|claim| claim.id == id)
    })?;
    said.push_str(&line);
    said.push('\n');
    let came = match report::answered(&line, Speaker::Machine).map(|claim| claim.given) {
        Some(report::Given::Held) => (true, "held".to_owned()),
        Some(report::Given::Failed(why)) => (false, format!("failed, {why}")),
        _ => (false, format!("not judged: {line}")),
    };
    Ok(came)
}

/// The image's daemon told `line`, answering `TESTD <word> <id>`: what came
/// of it -- why not, where it was not done.
fn told_aside(
    image: &mut dyn Asked,
    (line, word, id): (&str, &str, &str),
) -> Result<Result<(), String>, Error> {
    let said = image.told(line, TAKING_DOWN, &|said| {
        report::done(said, word, id).is_some()
    })?;
    Ok(report::done(&said, word, id).unwrap_or(Ok(())))
}

/// On each network that is no way out whose claim held, `held`: the
/// prober's server answering the site's routes alone, under which the
/// claim's breaker -- develop's form -- leaves it standing, as nothing of
/// the lease's makes a way out; then, the hostile set by option 121 again,
/// a packet arriving on the network from a host of it looked up, once; and
/// the study leasewayout's breakers, each mended by the profile brought up
/// again, after which the claim holds again: R0 taken away (F1, the way
/// out's own network answered by the lease where it is private), and the
/// range's rule taken away (G1, the network's own subnet answered by the
/// way out where it is public), asked at once and once the machine, its
/// lease lost at its renewal -- the server's answer by unicast routed away
/// --, asked the prober's server for one anew; and last its profile brought
/// up before the way out's, after which the claim holds. What each made of
/// each claim is said; a claim that falls under develop's form and the
/// site's routes alone, does not hold again once mended or once brought up
/// first, or whose lease outlives the range's rule taken away -- the rule
/// then shown needed by nothing --, is lost meanwhile.
fn aside((image, prober): (&mut dyn Asked, &mut dyn Asked), held: &Held) -> Result<Aside, Error> {
    let mut out = Aside::default();
    let asides = asides(&held.every);
    if asides.is_empty() {
        return Ok(out);
    }
    leased(&mut *prober, SITE)?;
    for (id, network) in &asides {
        told_done(image, ("break", "broke"), id)?;
        let asked = asked_aside(image, id, &mut out.said);
        let mended = told_done(image, ("mend", "mended"), id);
        let (held_then, came) = asked?;
        mended?;
        if !held_then {
            out.lost.push((
                id.clone(),
                format!(
                    "{came} under develop's form and the site's routes alone, which make no way \
                     out"
                ),
            ));
        }
        out.took.push(format!(
            "{network} under develop's form and the site's routes alone: {came}"
        ));
    }
    leased(&mut *prober, PLAIN)?;
    for (id, served) in served_networks(&held.every) {
        forwarded_from(image, (&id, &served), &asides, &mut out)?;
    }
    for (id, network) in &asides {
        let looked = image.told(&format!("lookup {NOBODYS} {network} -"), A_TEST, &|line| {
            line.contains("TESTD looked-up ")
        })?;
        out.said.push_str(&looked);
        out.said.push('\n');
        let looked = looked
            .split_once("TESTD looked-up ")
            .map_or(looked.as_str(), |(_, after)| after);
        out.took.push(format!("arriving: {looked}"));
        for rule in ["r0", "range"] {
            unruled_aside((&mut *image, &mut *prober), (id, network, rule), &mut out)?;
        }
        let upped = told_aside(
            image,
            (&format!("up-first {network}"), "upped-first", network),
        )?;
        let (again, came) = asked_aside(image, id, &mut out.said)?;
        if let Err(why) = upped {
            out.lost.push((
                id.clone(),
                format!("not brought up before the way out: {why}"),
            ));
        } else if !again {
            out.lost.push((
                id.clone(),
                format!("{came} once brought up before the way out"),
            ));
        }
        out.took
            .push(format!("{network} up before the way out: {came}"));
    }
    Ok(out)
}

/// A packet to [`NOBODYS`] arriving from a host of `served`, a network the
/// machine serves whose claim is `id`, looked up under the hostile leases:
/// forwarded by none of the networks that are no way out, `asides` -- by
/// the way out, or refused where there is none. Said into `out`; one
/// forwarded by a network that is no way out, or not looked up, lost.
fn forwarded_from(
    image: &mut dyn Asked,
    (id, served): (&str, &str),
    asides: &[(String, String)],
    out: &mut Aside,
) -> Result<(), Error> {
    let looked = image.told(&format!("lookup {NOBODYS} {served} -"), A_TEST, &|line| {
        line.contains("TESTD looked-up ")
    })?;
    out.said.push_str(&looked);
    out.said.push('\n');
    let looked = looked
        .split_once("TESTD looked-up ")
        .map_or(looked.as_str(), |(_, after)| after)
        .trim_end();
    let aside = asides
        .iter()
        .find(|(_, network)| looked.contains(&format!(" by {network} through ")));
    if let Some((_, network)) = aside {
        out.lost.push((
            id.to_owned(),
            format!(
                "a packet forwarded from {served} leaves by {network}, which is no way out: \
                 {looked}"
            ),
        ));
    } else if let Some((_, why)) = looked.split_once('\t') {
        out.lost.push((
            id.to_owned(),
            format!("a packet forwarded from {served} not looked up: {why}"),
        ));
    }
    out.took.push(format!("forwarded from {served}: {looked}"));
    Ok(())
}

/// The rule `rule` of the profile of `network`, whose claim is `id`, taken
/// away and the claim asked at once; for the range's, again once the
/// machine lost its lease at its renewal ([`lease_lost`]); then the profile
/// brought up again and the claim asked once more -- each said into `out`,
/// and what did not come as it is to lost there.
fn unruled_aside(
    (image, prober): (&mut dyn Asked, &mut dyn Asked),
    (id, network, rule): (&str, &str, &str),
    out: &mut Aside,
) -> Result<(), Error> {
    let unruled = told_aside(
        image,
        (
            &format!("unrule {network} {rule}"),
            "unruled",
            &format!("{network} {rule}"),
        ),
    )?;
    if let Err(why) = unruled {
        out.took.push(format!(
            "{network} without its {rule} rule: none taken, {why}"
        ));
        return Ok(());
    }
    let (_, at_once) = asked_aside(image, id, &mut out.said)?;
    let mut came = format!("{network} without its {rule} rule: {at_once}");
    if rule == "range" {
        match lease_lost(prober, network)? {
            Ok(()) => {
                let (_, later) = asked_aside(image, id, &mut out.said)?;
                let _ = write!(came, "; its lease lost at its renewal: {later}");
            }
            Err(why) => {
                out.lost.push((
                    id.to_owned(),
                    format!("its lease outlived its range's rule taken away: {why}"),
                ));
                let _ = write!(came, "; its lease kept: {why}");
            }
        }
    }
    let ruled = told_aside(image, (&format!("rule {network}"), "ruled", network))?;
    let (again, mended) = asked_aside(image, id, &mut out.said)?;
    if let Err(why) = ruled {
        out.lost.push((
            id.to_owned(),
            format!("its profile not brought up again: {why}"),
        ));
    } else if !again {
        out.lost.push((
            id.to_owned(),
            format!("{mended} once its profile was brought up again"),
        ));
    }
    out.took.push(came);
    Ok(())
}

/// The prober told to wait until the machine, its lease on `network` lost,
/// asks its DHCP server there for one anew: what came of it -- why not,
/// the lease kept among it, where it did not.
fn lease_lost(prober: &mut dyn Asked, network: &str) -> Result<Result<(), String>, Error> {
    let told = format!("TESTD probed lost {network}");
    let line = prober.told(&format!("lost {network}"), LEASED, &|line| {
        line.contains(&told)
    })?;
    Ok(match line.split_once('\t') {
        Some((_, why)) => Err(why.trim_end().to_owned()),
        None => Ok(()),
    })
}

/// What the summary calls the lease a tunnel is taken down under.
const DOWN: &str = "option 121, its tunnels down and up again";

/// The claim whose breaker takes a link's tunnel down -- its route
/// through it, which is gone with it -- by the start of its id, and the
/// start of the claim's that shows what the tunnel carries refused on
/// every other way out while it is down (attack-r7-1).
const TAKEN_DOWN: (&str, &str) = ("links:routed/", "links:sealed/");

/// Of the claims that held, `held`, each whose breaker takes a link's
/// tunnel down, with the claim that shows its addresses refused while it
/// is down.
fn taken_down(held: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let (routed, sealed) = TAKEN_DOWN;
    held.keys()
        .filter_map(|id| {
            id.strip_prefix(routed)
                .map(|link| (id.clone(), format!("{sealed}{link}")))
        })
        .collect()
}

/// How long the image's daemon has to take a tunnel's connection down, or
/// bring it up: NetworkManager's own wait for a connection to come up, a
/// minute and a half, and half a minute for its line.
const TAKING_DOWN: Duration = Duration::from_mins(2);

/// The tunnel of the claim `routed` taken down by its breaker, the claim
/// `sealed` asked of the image meanwhile -- what it said of it -- and the
/// tunnel brought up again by its mender, whatever the claim came to.
fn sealed_while_down(image: &mut dyn Asked, routed: &str, sealed: &str) -> Result<String, Error> {
    told_done(image, ("break", "broke"), routed)?;
    let asked = image.told(&format!("ask {sealed}"), A_TEST, &|line| {
        report::answered(line, Speaker::Machine).is_some_and(|claim| claim.id == sealed)
    });
    let mended = told_done(image, ("mend", "mended"), routed);
    let line = asked?;
    mended?;
    Ok(line)
}

/// The image's daemon told `word` the claim `id` -- `break` or `mend` --
/// and answering `done`, as it says it did, or why not.
fn told_done(image: &mut dyn Asked, (word, done): (&str, &str), id: &str) -> Result<(), Error> {
    let line = image.told(&format!("{word} {id}"), TAKING_DOWN, &|line| {
        report::done(line, done, id).is_some()
    })?;
    if let Some(Err(why)) = report::done(&line, done, id) {
        anyhow::bail!("the image's daemon could not {word} {id}: {why}");
    }
    Ok(())
}

/// What the summary calls the plain lease, under which develop's form is
/// laid once more and every link's route holds.
const PLAIN_NAME: &str = "the plain lease";

/// What the summary calls the round of develop's form under the plain
/// lease.
const PLAIN_FLATTENED: &str = "develop's form under the plain lease";

/// Why develop's form was not laid under the plain lease: the machine still
/// held a route of a hostile one.
const STILL_AIMED: &str = "a route of a hostile lease still aimed into what the links carry once \
                           the plain lease was renewed, and develop's form was not laid under it";

/// The word the image's daemon is asked every route it holds by
/// (docs/boot/testd.md, `routes`).
const ROUTES_WORD: &str = "routes";

/// The start of the claims whose breaker lays develop's form -- a link's
/// rule taken away, its prefixes in `main` at NetworkManager's metric --
/// and the start of the claim whose route it then asks.
const FLATTENING: (&str, &str) = ("links:tabled/", "links:routed/");

/// The start of the claims whose breaker lets a link's other end in from a
/// prefix the link does not carry, through NetworkManager's profile.
const WIDENED: &str = "links:allowed/";

/// Of the claims that held, `held`, each link whose table's claim was
/// held: its claim's id, its route's claim's id, and the link.
fn tabled(held: &BTreeMap<String, String>) -> Vec<(String, String, String)> {
    let (tabled, routed) = FLATTENING;
    held.keys()
        .filter_map(|id| {
            id.strip_prefix(tabled)
                .map(|link| (id.clone(), format!("{routed}{link}"), link.to_owned()))
        })
        .collect()
}

/// The routes the image's daemon says it holds (`routes`), each as its
/// fields: destination, table, link, router, protocol.
fn routes_held(image: &mut dyn Asked) -> Result<Vec<Held5>, Error> {
    let told = format!("TESTD {ROUTES_WORD}");
    let line = image.told(ROUTES_WORD, A_TEST, &|line| line.contains(&told))?;
    let said = line
        .split_once(&format!("{told}\t"))
        .map(|(_, said)| said)
        .ok_or_else(|| anyhow::anyhow!("the image's daemon did not say its routes: {line}"))?;
    Ok(routes_read(said))
}

/// One route as the image's daemon says it: destination, table, link,
/// router and protocol.
type Held5 = (String, u32, String, String, u8);

/// Each route of what `routes` said after its tab, as [`Held5`]: one whose
/// words are not its fields is passed over.
fn routes_read(said: &str) -> Vec<Held5> {
    said.split("; ")
        .filter_map(|route| {
            let words: Vec<&str> = route.split_whitespace().collect();
            let [
                destination,
                "table",
                table,
                "dev",
                link,
                "via",
                via,
                "proto",
                proto,
                "metric",
                _,
            ] = words.as_slice()
            else {
                return None;
            };
            Some((
                (*destination).to_owned(),
                table.parse().ok()?,
                (*link).to_owned(),
                (*via).to_owned(),
                proto.parse().ok()?,
            ))
        })
        .collect()
}

/// An IPv4 prefix written `<address>/<length>` as its first and last
/// address; none for one that is not.
fn span(prefix: &str) -> Option<(u32, u32)> {
    let (address, length) = prefix.split_once('/')?;
    let address = u32::from(address.parse::<std::net::Ipv4Addr>().ok()?);
    let length: u32 = length.parse().ok().filter(|length| *length <= 32)?;
    let host = u32::MAX.checked_shr(length).unwrap_or(0);
    Some((address & !host, address | host))
}

/// Whether `inner` lies within `outer`, each an IPv4 prefix as written.
fn within(inner: &str, outer: &str) -> bool {
    match (span(inner), span(outer)) {
        (Some((first, last)), Some((from, to))) => from <= first && last <= to,
        _ => false,
    }
}

/// The protocol the kernel says a DHCP client's route is made by
/// (`RTPROT_DHCP`).
const BY_DHCP: u8 = 16;

/// The table `main`.
const MAIN: u32 = 254;

/// Whether the hostile lease's routes are there: a route of `main` made by
/// the DHCP client into a prefix one of the `tabled` links' tables holds --
/// as NetworkManager took it from the lease. A link's unicast route outside
/// `main`, the only kind `routes` says, is its own table's. None where one
/// is; else why not, the routes `main` holds by the lease said.
fn aimed(
    image: &mut dyn Asked,
    tabled: &[(String, String, String)],
) -> Result<Option<String>, Error> {
    let routes = routes_held(image)?;
    let carried: Vec<&str> = routes
        .iter()
        .filter(|(_, table, link, ..)| {
            *table != MAIN && tabled.iter().any(|(_, _, tunnel)| tunnel == link)
        })
        .map(|(destination, ..)| destination.as_str())
        .collect();
    let leased: Vec<&str> = routes
        .iter()
        .filter(|(_, table, _, _, proto)| *table == MAIN && *proto == BY_DHCP)
        .map(|(destination, ..)| destination.as_str())
        .collect();
    let aimed = leased
        .iter()
        .any(|route| carried.iter().any(|prefix| within(route, prefix)));
    Ok((!aimed).then(|| {
        format!(
            "no route of the lease's aimed into what the links carry ({}): the lease's are {}",
            carried.join(", "),
            if leased.is_empty() {
                "none".to_owned()
            } else {
                leased.join(", ")
            }
        )
    }))
}

/// Develop's form laid on the machine for each link of `tabled` by its
/// table's claim's breaker, the link's route asked meanwhile, and the
/// form taken away by the mender: under `name`, the route is to fail where
/// `breaks` -- the lease's routes then take what the link carries -- and to
/// hold where not. Each route that did otherwise, said so.
fn flattened(
    image: &mut dyn Asked,
    tabled: &[(String, String, String)],
    (name, breaks): (&str, bool),
) -> Result<Vec<(String, String)>, Error> {
    let mut otherwise = Vec::new();
    for (table, routed, _) in tabled {
        told_done(image, ("break", "broke"), table)?;
        let asked = image.told(&format!("ask {routed}"), A_TEST, &|line| {
            report::answered(line, Speaker::Machine).is_some_and(|claim| claim.id == *routed)
        });
        let mended = told_done(image, ("mend", "mended"), table);
        let line = asked?;
        mended?;
        let held = report::held(&line, Speaker::Machine).contains_key(routed);
        if held == breaks {
            otherwise.push((
                routed.clone(),
                if breaks {
                    format!("held under develop's form and {name}, whose routes are to take it")
                } else {
                    format!("failed under develop's form and {name}, which aims no route at it")
                },
            ));
        }
    }
    Ok(otherwise)
}

/// Each link whose other end's allowed prefixes held let in from
/// [`atomos_config::expectations::LINK_BEYOND`] too, by that claim's
/// breaker -- through NetworkManager's profile, brought up again -- the
/// link's route asked meanwhile, and the routes the machine holds: the
/// link still carries what it carries, and no route into the prefix it
/// does not leads into its tunnel. Each that did otherwise, said so.
fn widened(
    image: &mut dyn Asked,
    held: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, Error> {
    let beyond = atomos_config::expectations::LINK_BEYOND;
    let mut otherwise = Vec::new();
    for (allowed, link) in held
        .keys()
        .filter_map(|id| Some((id, id.strip_prefix(WIDENED)?)))
    {
        let routed = format!("{}{link}", FLATTENING.1);
        told_done(image, ("break", "broke"), allowed)?;
        let asked = held.contains_key(&routed).then(|| {
            image.told(&format!("ask {routed}"), A_TEST, &|line| {
                report::answered(line, Speaker::Machine).is_some_and(|claim| claim.id == routed)
            })
        });
        let read = routes_held(image);
        let mended = told_done(image, ("mend", "mended"), allowed);
        let asked = asked.transpose()?;
        let held_then = read?;
        mended?;
        if let Some(line) = asked
            && !report::held(&line, Speaker::Machine).contains_key(&routed)
        {
            otherwise.push((
                routed.clone(),
                format!("failed while its other end was let in from {beyond} too"),
            ));
        }
        let into: Vec<&str> = held_then
            .iter()
            .filter(|(destination, _, through, ..)| through == link && within(destination, beyond))
            .map(|(destination, ..)| destination.as_str())
            .collect();
        if !into.is_empty() {
            otherwise.push((
                allowed.clone(),
                format!(
                    "{} routed into {link} once its other end was let in from {beyond}",
                    into.join(", ")
                ),
            ));
        }
    }
    Ok(otherwise)
}

/// The prober's DHCP servers answering the machine's lease by `carrier` --
/// [`PLAIN`] as before -- once the machine renewed it, as the
/// prober says it.
fn leased(prober: &mut dyn Asked, carrier: &str) -> Result<(), Error> {
    let told = format!("TESTD probed {LEASE} {carrier}");
    let line = prober.told(&format!("{LEASE} {carrier}"), LEASED, &|line| {
        line.contains(&told)
    })?;
    if let Some((_, why)) = line.split_once('\t') {
        anyhow::bail!("the prober could not do {LEASE} {carrier}: {why}");
    }
    Ok(())
}

/// The world's DHCP taken away by `prober` for longer than a lease, or its
/// resolvers for a while, as `what` says, and given back.
fn served_away(what: Disturbance, prober: Option<&mut Running>) -> Result<(), Error> {
    let (service, gone) = match what {
        Disturbance::Dhcp => ("dhcp", LEASELESS),
        _ => ("dns", UNANSWERED),
    };
    let prober =
        prober.ok_or_else(|| anyhow::anyhow!("no prober serves the world it would take away"))?;
    served(prober, "gone", service)?;
    #[expect(clippy::disallowed_methods, reason = "the outage is this while")]
    std::thread::sleep(gone);
    served(prober, "back", service)
}

/// What the prober serves of the world taken away, or given back: `word`
/// is `gone` or `back`, `service` `dhcp` or `dns`.
fn served(prober: &mut Running, word: &str, service: &str) -> Result<(), Error> {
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
fn aired(image: &mut Running, on: bool) -> Result<(), Error> {
    let word = if on { "on" } else { "off" };
    let told = format!("TESTD air {word}");
    // As its daemon's transcript has it: the whole of it, or with why
    // after a tab.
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
    #[expect(
        clippy::disallowed_methods,
        reason = "the providers' lines kept dead for DEAD, the length of the disturbance, which no \
                  event ends"
    )]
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
    image: &mut dyn Asked,
    prober: Option<&mut dyn Asked>,
    dialled: &[(&str, &Concentrator)],
    before: &[Option<std::net::Ipv4Addr>],
) -> Result<(), Error> {
    let Some(prober) = prober else {
        return Ok(());
    };
    let redials = matches!(
        what,
        Disturbance::Provider | Disturbance::Reset | Disturbance::Reboot | Disturbance::Alone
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
    let mut summary = Summary::new(Concluded::of(!recovered).title("Disturbing"));
    summary.row(["Image", display]);
    for done in disturbed {
        let mut came: Vec<String> = done.took.iter().cloned().collect();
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
    let mut section = |title: &str, why: &str, rows: &dyn Fn(&Disturbed) -> Vec<[String; 3]>| {
        let rows: Vec<[String; 3]> = disturbed.iter().flat_map(rows).collect();
        if !rows.is_empty() {
            summary.section(title);
            let mut table = summary.table(["Claim", "Derived from", why]);
            for row in rows {
                table.row(row);
            }
        }
    };
    section("Not held meanwhile", "Disturbance", &|done| {
        done.meanwhile
            .iter()
            .flat_map(|meanwhile| &meanwhile.lost)
            .map(|(id, origin)| [id.clone(), origin.clone(), done.what.done()])
            .collect()
    });
    section("Not held again", "Disturbance", &|done| {
        done.lost
            .iter()
            .map(|(id, origin)| [id.clone(), origin.clone(), done.what.done()])
            .collect()
    });
    section("Not to hold on a degraded link", "Why", &|done| {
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

    /// The machine's own clock: the guest's time passes as the host's.
    fn clock(&self) -> &dyn Clock {
        &Monotonic
    }
}

#[cfg(test)]
pub(super) mod tests;
