// SPDX-License-Identifier: Apache-2.0

//! The disturbed world (Q-148, Q-187): what is done to a machine once every
//! claim about it held -- its cables pulled out and plugged back, its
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

use super::failing_over;
use super::plan::World;
use super::qemu::{self, Running};
use super::report;

/// One thing done to a machine, in the order they are done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disturbance {
    /// The long run (Q-266): left alone for [`LIVED`] of the host's on the
    /// virtual clock, which a machine's own time races ahead on while it
    /// idles -- some eight hours of its own (measurement 0108), every short
    /// period of it run several times.
    Time,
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
    const ALL: [Self; 11] = [
        Self::Time,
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

    /// Whether there is anything to do for it on a machine that depends on
    /// `world`.
    fn applies(self, world: World) -> bool {
        match self {
            // Only where its time races: on the real clock, an hour is an
            // hour, and nothing of a year in it.
            Self::Time => qemu::Clock::under_test() == qemu::Clock::Virtual,
            Self::Cables | Self::Disk | Self::Reset | Self::Reboot => true,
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
    fn done(self) -> &'static str {
        match self {
            Self::Time => "some eight hours of its own passed",
            Self::Cables => "every cable pulled out and plugged back",
            Self::Provider => "its provider hung up, its line dead",
            Self::Air => "its access points off the air",
            Self::Uplink => "its first way out gone and back",
            Self::Dhcp => "DHCP gone for longer than a lease",
            Self::Dns => "the world's resolvers gone",
            Self::Disk => "its writable layer and each pool filled and emptied",
            Self::Reset => "its reset button pressed",
            Self::Reboot => "rebooted",
            Self::Member => "a member of its cluster gone",
        }
    }

    /// Whether every claim is asked again once it is done: not where the
    /// machine starts again and asks them itself, nor where what was done
    /// asked them already -- its own time passed, its cables, its way out.
    fn asks_again(self) -> bool {
        matches!(
            self,
            Self::Provider | Self::Air | Self::Dhcp | Self::Dns | Self::Disk | Self::Member
        )
    }

    /// The service of the world's the prober takes away, and for how long:
    /// DHCP for longer than a lease, or else the resolvers.
    fn served_away(self) -> (&'static str, Duration) {
        match self {
            Self::Dhcp => ("dhcp", LEASELESS),
            _ => ("dns", UNANSWERED),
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
    /// What was measured of it, where something was: how long the machine
    /// took to go out by the next way out, and by the first again.
    took: Option<String>,
}

impl Disturbed {
    /// Whether every claim held again.
    pub(crate) fn recovered(&self) -> bool {
        self.lost.is_empty()
    }
}

/// The machines as they run, how many cards the image has, and the
/// providers it dials, each with the network it is in front of.
pub(crate) struct Machines<'a> {
    pub(crate) image: &'a mut Running,
    pub(crate) cards: usize,
    pub(crate) prober: Option<&'a mut Running>,
    pub(crate) dialled: &'a [(&'a str, &'a atomos_pppoe::Concentrator)],
    /// A member of its cluster booted beside it, where one is, which is
    /// taken away a while.
    pub(crate) member: Option<&'a Running>,
    /// What is failed of several ways out, where it has them (Q-272).
    pub(crate) failover: Option<super::plan::Failover>,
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
/// claim again -- the prober's clock set to the image's first, which raced
/// ahead of it: on a network, the world keeps the time the machine serves,
/// and a certificate the machine issued by its own is not yet valid by a
/// clock hours behind it, as the first long run found.
fn lived(image: &mut Running, prober: Option<&mut Running>) -> Result<()> {
    std::thread::sleep(LIVED);
    if let Some(prober) = prober {
        // Each daemon's line as the console has it: after the kernel's time
        // and the daemon's name.
        let said = image.told("clock", TOLD, |line| clock_said(line).is_some())?;
        let seconds = clock_said(&said).unwrap_or_default();
        let set = prober.told(&format!("clock {seconds}"), TOLD, |line| {
            line.contains("TESTD probed clock ")
        })?;
        if let Some((_, why)) = set.split_once('\t') {
            anyhow::bail!("the prober's clock was not set to the machine's: {why}");
        }
    }
    image.tell("ask")
}

/// The seconds a machine's daemon said its clock is at, in a line of its
/// console's: `[  168570.78] atomos-testd[687]: TESTD clock 1793745069`.
fn clock_said(line: &str) -> Option<&str> {
    let (_, seconds) = line.split_once("TESTD clock ")?;
    let seconds = seconds.trim();
    seconds.parse::<u64>().ok().map(|_| seconds)
}

/// How long a daemon has to answer what it is told about its clock.
const TOLD: Duration = Duration::from_mins(1);

/// Another member of its cluster, `member`, stopped where it is and gone
/// [`GONE`], every claim asked after: brought back once they were answered
/// ([`once`]).
fn member_stopped(member: Option<&Running>) -> Result<()> {
    let member =
        member.ok_or_else(|| anyhow::anyhow!("no member of its cluster is booted beside it"))?;
    member.paused(true)?;
    std::thread::sleep(GONE);
    Ok(())
}

/// The member [`member_stopped`] stopped, for `what` stopped it, going on
/// where it was.
fn member_back(what: Disturbance, member: Option<&Running>) -> Result<()> {
    match (what, member) {
        (Disturbance::Member, Some(member)) => member.paused(false),
        _ => Ok(()),
    }
}

/// One disturbance, and the rounds after it.
fn once(
    what: Disturbance,
    machines: &mut Machines<'_>,
    held: &BTreeMap<String, String>,
) -> Result<Disturbed> {
    let image = &mut *machines.image;
    let from = image.said().len();
    // Where each session is now, which one dialled again after the
    // disturbance is not.
    let before: Vec<_> = machines
        .dialled
        .iter()
        .map(|(_, provider)| provider.machine_at())
        .collect();
    let mut took = None;
    match what {
        Disturbance::Time => lived(image, machines.prober.as_deref_mut())?,
        Disturbance::Uplink => {
            took = Some(failing_over::failed_over(
                image,
                machines.failover.as_ref(),
                held,
            )?);
        }
        Disturbance::Cables => failing_over::unplugged(image, machines.cards)?,
        Disturbance::Provider => hung_up(machines.dialled),
        Disturbance::Air => {
            aired(image, false)?;
            std::thread::sleep(SILENT);
            aired(image, true)?;
        }
        Disturbance::Dhcp | Disturbance::Dns => {
            let (service, gone) = what.served_away();
            let prober = machines
                .prober
                .as_deref_mut()
                .ok_or_else(|| anyhow::anyhow!("no prober serves the world it would take away"))?;
            served(prober, "gone", service)?;
            std::thread::sleep(gone);
            served(prober, "back", service)?;
        }
        Disturbance::Disk => filled(image, from)?,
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
        Disturbance::Member => member_stopped(machines.member)?,
    }
    // Every claim asked again, where the machine did not start again to ask
    // them itself and nothing above asked.
    if what.asks_again() {
        image.tell("ask")?;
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
    member_back(what, machines.member)?;
    let round = said.get(from..).unwrap_or_default().to_owned();
    let mut again = report::held(&round, "TESTD ");
    if let Some(prober) = machines.prober.as_deref_mut() {
        told_where(prober, machines.dialled)?;
        let from = prober.said().len();
        prober.tell("ask")?;
        let said = prober.until("the prober's round again", RECOVERING, |said| {
            said.get(from..)
                .is_some_and(|since| report::summed_up(since, "TESTD probed "))
        })?;
        again.extend(report::held(
            said.get(from..).unwrap_or_default(),
            "TESTD probed ",
        ));
        // The operator's own tests the prober asks, once each again.
        for id in report::left_to_the_prober(&round) {
            let line = prober.told(&format!("ask {id}"), A_TEST, |line| {
                report::answered(line, "TESTD probed ").is_some_and(|claim| claim.id == id)
            })?;
            again.extend(report::held(&line, "TESTD probed "));
        }
    }
    let lost = held
        .iter()
        .filter(|(id, _)| !again.contains_key(*id))
        .map(|(id, origin)| (id.clone(), origin.clone()))
        .collect();
    Ok(Disturbed { what, lost, took })
}

/// Each place the machine writes to filled and emptied by its daemon
/// (Q-265) -- what it said since `from` saying each was, or why not.
fn filled(image: &mut Running, from: usize) -> Result<()> {
    let line = image.told("full", FILLED, |line| line.contains("TESTD full done"))?;
    let said = image.said();
    unfilled(said.get(from..).unwrap_or(&line))
}

/// Whether every place the daemon said of in `since` was filled: each it
/// could not fill says so after a tab, which is why.
fn unfilled(since: &str) -> Result<()> {
    let unfilled: Vec<&str> = since
        .lines()
        .filter_map(|line| line.split_once("TESTD full ").map(|(_, after)| after))
        .filter(|after| after.contains('\t'))
        .collect();
    if !unfilled.is_empty() {
        anyhow::bail!(
            "a place it writes to was not filled: {}",
            unfilled.join("; ").replace('\t', ": ")
        );
    }
    Ok(())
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
fn hung_up(dialled: &[(&str, &atomos_pppoe::Concentrator)]) {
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
    dialled: &[(&str, &atomos_pppoe::Concentrator)],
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
fn told_where(prober: &mut Running, dialled: &[(&str, &atomos_pppoe::Concentrator)]) -> Result<()> {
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
        let line = prober.told(&format!("at {network} {at}"), A_TEST, |line| {
            line.contains(&told)
        })?;
        if let Some((_, why)) = line.split_once('\t') {
            anyhow::bail!("the prober could not follow the machine to {at} on {network}: {why}");
        }
    }
    Ok(())
}

/// The summary of what was done to `display`, and what did not hold again.
pub(crate) fn summary(display: &str, disturbed: &[Disturbed]) -> Summary {
    let recovered = disturbed.iter().all(Disturbed::recovered);
    let mut summary = Summary::new(if recovered {
        "Disturbing passed"
    } else {
        "Disturbing FAILED"
    });
    summary.row(["Image", display]);
    for done in disturbed {
        let mut came = if done.recovered() {
            "every claim held again".to_owned()
        } else {
            format!("{} did not hold again", done.lost.len())
        };
        if let Some(took) = &done.took {
            came = format!("{took}; {came}");
        }
        summary.row([done.what.done(), &came]);
    }
    if !recovered {
        summary.section("Not held again");
        for done in disturbed {
            for (id, origin) in &done.lost {
                summary.row([id.as_str(), origin.as_str(), done.what.done()]);
            }
        }
    }
    summary
}

/// A machine under QEMU, as a disturbance of its ways out asks it.
impl failing_over::Wire for Running {
    fn cable(&mut self, card: usize, plugged: bool) -> Result<()> {
        Running::cable(self, card, plugged)
    }

    fn tell(&mut self, line: &str) -> Result<()> {
        Running::tell(self, line)
    }

    fn told(
        &mut self,
        line: &str,
        patience: Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String> {
        Running::told(self, line, patience, answered)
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
    use atomos_output::Summary;

    use super::{Disturbance, Disturbed, LeftOut, World, summary};

    #[test]
    fn a_machine_s_clock_is_read_out_of_its_console_s_line() {
        assert_eq!(
            super::clock_said("[  168570.784151] atomos-testd[687]: TESTD clock 1793745069\r"),
            Some("1793745069")
        );
        assert_eq!(super::clock_said("TESTD clock soon"), None);
        assert_eq!(super::clock_said("TESTD probed clock 5"), None);
    }

    #[test]
    fn a_place_the_daemon_could_not_fill_is_said_with_why() {
        let filled = "[ 9.1] atomos-testd[1]: TESTD full upper 1073741824\r\n\
                      TESTD full pool at /srv/home 1006632960\nTESTD full done\n";
        assert!(super::unfilled(filled).is_ok());
        let why = super::unfilled(
            "TESTD full upper 1073741824\nTESTD full pool at /srv/home\tno space taken\n\
             TESTD full done\n",
        )
        .expect_err("the pool was not filled");
        assert_eq!(
            why.to_string(),
            "a place it writes to was not filled: pool at /srv/home: no space taken"
        );
    }

    #[test]
    fn each_disturbance_is_a_step_of_its_own_said_as_done_and_left_out_by_its_own_word() {
        let steps: Vec<&str> = Disturbance::ALL.iter().map(|what| what.step()).collect();
        let done: Vec<&str> = Disturbance::ALL.iter().map(|what| what.done()).collect();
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
    }

    #[test]
    fn every_claim_is_asked_again_where_nothing_else_asks_it() {
        let asking: Vec<Disturbance> = [
            Disturbance::Time,
            Disturbance::Cables,
            Disturbance::Provider,
            Disturbance::Air,
            Disturbance::Uplink,
            Disturbance::Dhcp,
            Disturbance::Dns,
            Disturbance::Disk,
            Disturbance::Reset,
            Disturbance::Reboot,
            Disturbance::Member,
        ]
        .into_iter()
        .filter(|what| what.asks_again())
        .collect();
        assert_eq!(
            asking,
            [
                Disturbance::Provider,
                Disturbance::Air,
                Disturbance::Dhcp,
                Disturbance::Dns,
                Disturbance::Disk,
                Disturbance::Member
            ]
        );
        assert_eq!(Disturbance::Dhcp.served_away(), ("dhcp", super::LEASELESS));
        assert_eq!(Disturbance::Dns.served_away(), ("dns", super::UNANSWERED));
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
        super::member_back(Disturbance::Disk, None).expect("nothing to do");
        super::member_back(Disturbance::Member, None).expect("none was stopped");
        // A member beside it whose hypervisor cannot be asked: neither
        // stopped nor brought back, and said so by its name.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut member = crate::testing::qemu::tests::unaskable(temporary.path());
        for refused in [
            super::member_stopped(Some(&member)),
            super::member_back(Disturbance::Member, Some(&member)),
        ] {
            let said = atomos_journal::said(refused.expect_err("not asked").as_ref());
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
            member: true,
        };
        assert_eq!(
            Disturbance::chosen(&[], everything),
            [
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
                &[LeftOut::Reset, LeftOut::Dhcp, LeftOut::Air, LeftOut::Uplink],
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
    fn what_did_not_hold_again_is_named_with_where_it_was_written_and_what_was_done() {
        let came = [
            Disturbed {
                what: Disturbance::Cables,
                lost: Vec::new(),
                took: None,
            },
            Disturbed {
                what: Disturbance::Reset,
                lost: vec![(
                    "services:resolver/office".to_owned(),
                    "networks.role:41".to_owned(),
                )],
                took: None,
            },
            Disturbed {
                what: Disturbance::Uplink,
                lost: Vec::new(),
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
}
