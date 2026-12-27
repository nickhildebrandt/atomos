// SPDX-License-Identifier: Apache-2.0

//! The disturbed world (Q-148, Q-187): what is done to a machine once every
//! claim about it held -- every wired segment it is on delayed, and then lossy,
//! every claim of both machines asked while it is and again once it is
//! clear, beside each other (M3.175, M3.197), its cables pulled out and
//! plugged back, its
//! provider hanging up on a line gone dead, the access points of its WLANs
//! off the air, DHCP and the world's resolvers gone for a while, its
//! writable layer and each pool filled until a write is refused and emptied
//! again (Q-265), another member of its cluster gone a while, its start
//! with every other member gone (decision 0148), its reset button
//! pressed, a clean reboot -- each
//! followed by a round of every claim on both machines, which has to hold
//! again as it held before. Every disturbance by default where the machine
//! depends on what it disturbs; an option leaves out one, or all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::Error;
use atomos_output::{Output, Summary};
use atomos_provider_simulator::Concentrator;
use atomos_test_world::answer::{ALONE_STATES, Speaker};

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
    const ALL: [Self; 14] = [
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
    let members = machines.members;
    let stopped = members_stopped(members);
    let came = stopped.and_then(|()| alone_and_joined(machines, held));
    let going_on = members.iter().try_for_each(|member| member.paused(false));
    let came = came?;
    going_on?;
    Ok(came)
}

/// Every one of `members` stopped where it is: none where there is none.
fn members_stopped(members: &[Running]) -> Result<(), Error> {
    if members.is_empty() {
        anyhow::bail!("no member of its cluster is booted beside it");
    }
    members.iter().try_for_each(|member| member.paused(true))
}

/// The rounds of [`alone`], its members stopped: the start, the first
/// member back, and every one.
fn alone_and_joined(machines: &mut Machines<'_>, held: &Held) -> Result<Disturbed, Error> {
    let image = &mut *machines.image;
    let from = image.said()?.len();
    let before: Vec<_> = machines
        .dialled
        .iter()
        .map(|(_, provider)| provider.machine_at())
        .collect();
    image.reboots_in_place(true)?;
    let told = image.told(atomos_test_world::answer::ALONE, A_TEST, |line| {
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
        image,
        machines.prober.as_deref_mut(),
        machines.dialled,
        &before,
    )?;
    said_alone(&mut *image, from)?;
    // One member back: k3s's start waited for, a quorum of two again, and
    // the start's round answered to its end.
    let (first, others) = machines
        .members
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("no member of its cluster is booted beside it"))?;
    first.paused(false)?;
    let back = std::time::Instant::now();
    let said = image.until(
        "every claim answered at its start alone",
        RECOVERING,
        |said| {
            said.get(from..)
                .is_some_and(|since| report::summed_up(since, "TESTD "))
        },
    )?;
    image.reboots_in_place(false)?;
    let round = asked_again(
        said.get(from..).unwrap_or_default(),
        probing(&mut machines.prober),
        machines.dialled,
    )?;
    let (lost_alone, left) = alone_judged(held, &round);
    let k3s = atomos_config::project::K3S_UNIT;
    let answer = image.told(
        &format!("{} {k3s}", atomos_test_world::answer::READY),
        JOINED,
        |line| report::done(line, atomos_test_world::answer::READY, k3s).is_some(),
    )?;
    if let Some(Err(why)) = report::done(&answer, atomos_test_world::answer::READY, k3s) {
        anyhow::bail!("{k3s} did not start once a member of its cluster was back: {why}");
    }
    let joined = back.elapsed();
    let state = state(&mut *image, k3s)?;
    if state != "active" {
        anyhow::bail!("{k3s} was {state} once it started, not active");
    }
    // Every member back: the quorum whole, and every claim asked again.
    others.iter().try_for_each(|member| member.paused(false))?;
    whole_again(&mut *image)?;
    let again = asked_beside(
        &mut *image,
        probing(&mut machines.prober),
        (machines.dialled, &held.tests),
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
fn said_alone(image: &mut Running, from: usize) -> Result<(), Error> {
    let started = image.until(
        "its start alone said its targets and k3s",
        RECOVERING,
        |said| {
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
            report::could_not(&start, "TESTD alone unread")
                .unwrap_or_else(|| "the daemon said nothing of it".to_owned())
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
    image: &mut Running,
    prober: Option<&mut Running>,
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

    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn pause(&mut self, how_long: Duration) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the while the failover's scenario lets pass: the cables kept out, the length \
                      of the disturbance, or the second between two questions to a guest that \
                      says nothing when its links change"
        )]
        std::thread::sleep(how_long);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::BTreeMap;

    use atomos_output::Summary;

    use super::super::impairment::Impairment;
    use super::{Disturbance, Disturbed, Held, LeftOut, Meanwhile, World, summary};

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
        // A start alone starts it again as much (decision 0148, amended
        // 2026-12-27).
        let (done, left) = Disturbance::measurable(every.clone(), true);
        assert_eq!(
            left,
            [Disturbance::Alone, Disturbance::Reset, Disturbance::Reboot]
        );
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
            ["alone", "reset", "reboot"]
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
            probed: std::collections::BTreeSet::new(),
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
        let refused = super::member_stopped(None).expect_err("none beside it");
        assert_eq!(
            refused.to_string(),
            "no member of its cluster is booted beside it"
        );
        // Nothing to bring back after any other disturbance, or where none
        // was stopped.
        let mut image = Scripted::saying(&[]);
        super::member_back(Disturbance::Disk, None, &mut image).expect("nothing to do");
        super::member_back(Disturbance::Member, None, &mut image).expect("none was stopped");
        assert!(image.told.is_empty(), "nothing asked: {:?}", image.told);
        // A member beside it whose hypervisor cannot be asked: neither
        // stopped nor brought back, and said so by its name.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut member = crate::testing::qemu::tests::unaskable(temporary.path());
        for refused in [
            super::member_stopped(Some(&member)),
            super::member_back(Disturbance::Member, Some(&member), &mut image),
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
            alone: true,
            ..World::default()
        };
        let done = [
            LeftOut::Cables,
            LeftOut::Disk,
            LeftOut::Reset,
            LeftOut::Reboot,
        ];
        assert_eq!(
            Disturbance::chosen(&done, clustered),
            [Disturbance::Member, Disturbance::Alone]
        );
        let mut and_member = done.to_vec();
        and_member.push(LeftOut::Member);
        assert_eq!(
            Disturbance::chosen(&and_member, clustered),
            [Disturbance::Alone]
        );
        and_member.push(LeftOut::Alone);
        assert_eq!(Disturbance::chosen(&and_member, clustered), []);
        // A member left running beside it -- one not booted, or the hub --
        // keeps a quorum: it is taken away, but the start is never alone.
        let one_beside = World {
            alone: false,
            ..clustered
        };
        assert_eq!(
            Disturbance::chosen(&done, one_beside),
            [Disturbance::Member]
        );
        // A machine of no cluster has neither.
        assert_eq!(Disturbance::chosen(&done, World::default()), []);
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
            alone: true,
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
                Disturbance::Alone,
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
                Disturbance::Alone,
                Disturbance::Reboot
            ]
        );
        assert_eq!(
            Disturbance::chosen(&[LeftOut::Disturbing, LeftOut::Reset], everything),
            []
        );
    }

    #[test]
    fn a_machine_is_disturbed_only_by_what_its_world_holds() {
        // Technique: partition of the world, one part each. Oracle:
        // the manual's "How a machine is tested", its table of
        // disturbances, column "To which machine".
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
            },
            Disturbed {
                what: Disturbance::Uplink,
                lost: Vec::new(),
                meanwhile: None,
                took: Some("out by lte in 2.1 s, back by fibre in 1.0 s".to_owned()),
                said: String::new(),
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
        assert_eq!(kept.told, ["quorum"]);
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
            "quorum: not answered"
        );
        assert!(super::WHOLE_AGAIN > atomos_test_world::answer::VOTER_WAITED);
    }

    #[test]
    fn a_member_started_alone_is_said_so_in_the_order_of_what_is_done_to_it() {
        // Requirement: decision 0148, amended 2026-12-27 (the review of
        // block k3sordered, finding 3) -- a member started again with its
        // cluster's other members gone, after one gone a while and before
        // it is reset or rebooted, left out by its own word. Technique:
        // partition of the world, a member or not. Oracle: the decision and
        // the manual's "How a machine is tested", its table of disturbances.
        let order = Disturbance::ALL;
        let at = |what| order.iter().position(|of| *of == what).expect("one");
        assert_eq!(at(Disturbance::Alone), at(Disturbance::Member) + 1);
        assert_eq!(at(Disturbance::Reset), at(Disturbance::Alone) + 1);
        assert!(Disturbance::Alone.restarts());
        assert_eq!(Disturbance::Alone.left_out_by(), LeftOut::Alone);
        assert_eq!(Disturbance::Alone.word(), "alone");
        assert_eq!(
            Disturbance::Alone.step(),
            "Start it again with every other member of its cluster gone, see k3s wait and join \
             as one comes back, and ask every claim again"
        );
        assert_eq!(
            Disturbance::Alone.done(),
            "started with its cluster's other members gone"
        );
        // Its targets reached, k3s's authorities laid down, k3s waiting;
        // and k3s ready within as long as a claim that takes the voter
        // waits for the quorum.
        assert_eq!(
            super::ALONE_STATES,
            [
                ("multi-user.target", "active"),
                ("boot-complete.target", "active"),
                ("atomos-k3s-authorities.service", "active"),
                ("k3s.service", "activating"),
            ]
        );
        assert!(super::JOINED > atomos_test_world::answer::VOTER_WAITED);
        // Each state read from its own line of what the daemon said, the
        // first, never from a line after it.
        let said = "[ 6.8] TESTD alone\tits cluster's\r\n\
                    [ 6.9] TESTD state multi-user.target\tactive\r\n\
                    [ 7.0] TESTD state k3s.service\tactivating\r\n\
                    [ 7.1] TESTD ok identity:named [x:1]\r\n";
        assert_eq!(
            super::stated_in(said, "k3s.service"),
            Some(Ok("activating"))
        );
        assert_eq!(
            super::stated_in(said, "multi-user.target"),
            Some(Ok("active"))
        );
        assert_eq!(super::stated_in(said, "boot-complete.target"), None);
        // None to stop where none is beside it.
        let refused = super::members_stopped(&[]).expect_err("none beside it");
        assert_eq!(
            refused.to_string(),
            "no member of its cluster is booted beside it"
        );
    }

    #[test]
    fn a_unit_s_state_at_a_start_alone_is_read_on_the_daemon_s_line() {
        // Requirement: k3s waits at a start alone, read as its daemon says
        // it (docs/boot/testd.md, `state <unit>`). Technique: partition of
        // the daemon's answer -- a state, one unread, none. Oracle: the
        // daemon's own line.
        let mut waiting = Scripted::saying(&["TESTD state k3s.service\tactivating\n"]);
        assert_eq!(
            super::state(&mut waiting, "k3s.service").expect("read"),
            "activating"
        );
        assert_eq!(waiting.told, ["state k3s.service"]);
        let mut unread = Scripted::saying(&["TESTD state k3s.service\tunread: no bus\n"]);
        assert_eq!(
            super::state(&mut unread, "k3s.service")
                .expect_err("unread")
                .to_string(),
            "k3s.service's state was not read: no bus"
        );
        let mut silent = Scripted::saying(&["TESTD state multi-user.target\tactive\n"]);
        assert_eq!(
            super::state(&mut silent, "k3s.service")
                .expect_err("unanswered")
                .to_string(),
            "state k3s.service: not answered"
        );
    }

    #[test]
    fn a_start_alone_loses_no_claim_of_its_cluster_s_and_every_other_one_it_does_not_hold() {
        // Requirement: decision 0148, amended 2026-12-27 -- at a start alone
        // every claim that held before holds but its cluster's, which are
        // left, said, and counted. Technique: partition of the claims --
        // the base's held, the base's failed, k3s's left by the daemon, an
        // attack left so, the prober's of the cluster's declaration, the
        // daemon's of it, which needs no other member. Oracle: the daemon's
        // reason, THE_CLUSTER_AWAY, and the decision.
        use atomos_test_world::answer::THE_CLUSTER_AWAY;
        let held = Held {
            every: BTreeMap::from([
                ("system:hostname".to_owned(), "hostname:2".to_owned()),
                ("system:locale".to_owned(), "locale:4".to_owned()),
                (
                    "hardening:vm.overcommit_memory".to_owned(),
                    "atomos.project.yaml: sites.cluster:3".to_owned(),
                ),
                (
                    "k3s:ready".to_owned(),
                    "atomos.project.yaml: sites.cluster:3".to_owned(),
                ),
                ("layers:lower".to_owned(), "layers:-".to_owned()),
                (
                    "ports:api".to_owned(),
                    "atomos.project.yaml: sites.cluster.network:9".to_owned(),
                ),
                (
                    "ports:clusters".to_owned(),
                    "atomos.project.yaml: sites.clusters:4".to_owned(),
                ),
            ]),
            tests: Vec::new(),
            attacks: std::collections::BTreeSet::from(["layers:lower".to_owned()]),
            probed: std::collections::BTreeSet::from(
                ["ports:api", "ports:clusters"].map(str::to_owned),
            ),
        };
        let said = format!(
            "TESTD alone\t{THE_CLUSTER_AWAY}\n\
             TESTD ok system:hostname [hostname:2]\n\
             TESTD failed system:locale [locale:4]\tC\n\
             TESTD failed hardening:vm.overcommit_memory [atomos.project.yaml: sites.cluster:3]\t0\n\
             TESTD elsewhere k3s:ready [atomos.project.yaml: sites.cluster:3]\t{THE_CLUSTER_AWAY}\n\
             TESTD elsewhere layers:lower [layers:-]\t{THE_CLUSTER_AWAY}\n\
             TESTD probed failed ports:api [atomos.project.yaml: sites.cluster.network:9]\tclosed\n\
             TESTD probed failed ports:clusters [atomos.project.yaml: sites.clusters:4]\tclosed\n"
        );
        // A field that only begins as the cluster's is another's; the
        // daemon's claim of the cluster's declaration is lost.
        assert_eq!(
            super::alone_judged(&held, &said),
            (
                vec![
                    (
                        "hardening:vm.overcommit_memory".to_owned(),
                        "atomos.project.yaml: sites.cluster:3".to_owned()
                    ),
                    (
                        "ports:clusters".to_owned(),
                        "atomos.project.yaml: sites.clusters:4".to_owned()
                    ),
                    ("system:locale".to_owned(), "locale:4".to_owned())
                ],
                3
            )
        );
        assert!(super::of_the_cluster("sites.cluster.machines:5"));
        assert!(!super::of_the_cluster("hostname:2"));
    }

    /// A daemon on its line that says, at each line it is told, the next of
    /// what it was given to say -- as a machine's daemon answers a round --
    /// and remembers what it was told.
    pub(in crate::testing) struct Scripted {
        said: String,
        answers: std::collections::VecDeque<&'static str>,
        pub(in crate::testing) told: Vec<String>,
        /// How long each wait for what it says was to be.
        pub(in crate::testing) waited: Vec<std::time::Duration>,
    }

    impl Scripted {
        pub(in crate::testing) fn saying(answers: &[&'static str]) -> Self {
            Self {
                said: "[ 1.0] booted\n".to_owned(),
                answers: answers.iter().copied().collect(),
                told: Vec::new(),
                waited: Vec::new(),
            }
        }

        /// One that has said `said` as it came up, and says nothing more.
        pub(in crate::testing) fn having_said(said: &str) -> Self {
            Self {
                said: said.to_owned(),
                ..Self::saying(&[])
            }
        }
    }

    impl super::Asked for Scripted {
        fn said(&self) -> Result<String, anyhow::Error> {
            Ok(self.said.clone())
        }

        fn tell(&mut self, line: &str) -> Result<(), anyhow::Error> {
            self.told.push(line.to_owned());
            self.said
                .push_str(self.answers.pop_front().unwrap_or_default());
            Ok(())
        }

        fn until(
            &mut self,
            waiting_for: &str,
            patience: std::time::Duration,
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
            _: std::time::Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, anyhow::Error> {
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
        assert_eq!(image.told, ["ask", "ask"]);
        assert_eq!(
            prober.told,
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
        assert_eq!(image.told, ["ask", "ask"]);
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
        assert_eq!(image.told, ["ask"]);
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
        assert_eq!(image.told, ["ask", "ask"]);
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
        assert_eq!(image.told, ["ask", "ask", "ask"]);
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
            members: &[],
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
        // Technique: partition -- no prober. Oracle: what held of the
        // image's round, as the disturbing run's rule reads it.
        let again = super::asked_again(
            "TESTD ok dns:asks/lan [networks.role:4]\n\
             TESTD failed ntp:synchronised [time.servers:2]\tno answer\n",
            None,
            &[],
        )
        .expect("asked again");
        assert_eq!(
            super::held_in(&again).keys().collect::<Vec<_>>(),
            ["dns:asks/lan"]
        );
    }
}
