// SPDX-License-Identifier: Apache-2.0

//! A network that is no way out under the disturbed world (finding
//! acts-r5-1): its claim asked under the site's routes alone, where
//! develop's form leaves it standing, and under the hostile set again, a
//! packet forwarded from a served network looked up, each of the study
//! leasewayout's breakers taken and said, and a lease lost waited for.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::Error;
use atomos_test_record::Verdict;
use atomos_test_world::answer::{PLAIN, Speaker};

use super::super::qemu::Asked;
use super::super::report;
use super::{A_TEST, Held, LEASED, TAKING_DOWN, leased, told_done};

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

/// What came of the networks that are no way out under [`super::routed`]: what
/// did not hold that is to, what each breaker made of each claim, and what
/// the image's daemon said.
#[derive(Debug, Default)]
pub(super) struct Aside {
    pub(super) lost: Vec<(String, String)>,
    pub(super) took: Vec<String>,
    pub(super) said: String,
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
    let came = match report::answered(&line, Speaker::Machine).map(|claim| claim.answer) {
        Some(report::Answer {
            verdict: Verdict::Held,
            ..
        }) => (true, "held".to_owned()),
        Some(report::Answer {
            verdict: Verdict::Failed,
            reason,
        }) => (false, format!("failed, {reason}")),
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
/// claim's breaker, the route it adds itself taken away again -- develop's
/// form alone -- leaves it standing, as nothing of the lease's makes a way
/// out; then, the hostile set by option 121 again,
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
pub(super) fn aside(
    (image, prober): (&mut dyn Asked, &mut dyn Asked),
    held: &Held,
) -> Result<Aside, Error> {
    let mut out = Aside::default();
    let asides = asides(&held.every);
    if asides.is_empty() {
        return Ok(out);
    }
    leased(&mut *prober, SITE)?;
    for (id, network) in &asides {
        told_done(image, ("break", "broke"), id)?;
        // The breaker's own route, which answers under every lease, away:
        // what is asked is what the lease's routes answer.
        let unrouted = told_aside(image, (&format!("unroute {network}"), "unrouted", network));
        let asked = asked_aside(image, id, &mut out.said);
        let mended = told_done(image, ("mend", "mended"), id);
        let (held_then, came) = asked?;
        mended?;
        if let Err(why) = unrouted? {
            out.lost.push((
                id.clone(),
                format!("the route its breaker adds was not taken away: {why}"),
            ));
        } else if !held_then {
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

#[cfg(test)]
mod tests {
    use super::super::Held;
    use super::super::tests::held_by_a_router;
    use crate::testing::tests::scripted::Scripted;

    /// A side network's claim's line, held.
    const PUBLIC_HELD: &str = "TESTD ok networks:no_way_out/public [networks.range:9]\n";

    /// Verifies: REQ-NET-873, REQ-NET-875, REQ-NET-876. Technique: scenario. Oracle: specification.
    #[test]
    fn a_side_network_s_claim_stands_under_the_site_s_routes_and_each_breaker_is_said() {
        // Leaseprivate's disturbance (finding acts-r5-1) -- under
        // the site's routes alone develop's form leaves the claim standing;
        // under the hostile set again a packet arriving on the network is
        // looked up, R0 and the range's rule are each taken away, the claim
        // asked at once and, for the range's, once the prober saw the machine
        // ask anew for the lease it lost, each mended by the profile brought
        // up again, and last the profile brought up before the way out's,
        // after which the claim holds.
        // Technique: scenario with scripted daemons, the order of what each
        // was told. Oracle: the brief's breakers (2) and (3), and the manual's
        // table of disturbances, row `routes`.
        let held = Held::of(&format!("{PUBLIC_HELD}TESTD summary 1\n"), "", "");
        let f1 = "TESTD failed networks:no_way_out/public [networks.range:9]\t10.100.0.1 by public \
              through 198.19.2.1, table 2001's 10.100.0.0/25 at 101, where it is routed by \
              uplink, the way out\n";
        let g1 = "TESTD failed networks:no_way_out/public [networks.range:9]\t198.19.2.1 by uplink \
              through 10.100.0.1, table 254's 0.0.0.0/0 at 100, where it is routed by public, \
              its own network\n";
        let mut image = Scripted::saying(&[
            "TESTD broke networks:no_way_out/public\n",
            "TESTD unrouted public\n",
            PUBLIC_HELD,
            "TESTD mended networks:no_way_out/public\n",
            "TESTD looked-up 192.0.2.1 from 198.19.2.1 on public by uplink through 10.100.0.1, \
         table 254's 0.0.0.0/0 at 100\n",
            "TESTD unruled public r0\n",
            f1,
            "TESTD ruled public\n",
            PUBLIC_HELD,
            "TESTD unruled public range\n",
            g1,
            g1,
            "TESTD ruled public\n",
            PUBLIC_HELD,
            "TESTD upped-first public\n",
            PUBLIC_HELD,
        ]);
        let mut prober = Scripted::saying(&[
            "TESTD probed lease site\n",
            "TESTD probed lease plain\n",
            "TESTD probed lost public\n",
        ]);
        let done = super::aside((&mut image, &mut prober), &held).expect("asked");
        assert_eq!(prober.done, ["lease site", "lease plain", "lost public"]);
        assert_eq!(
            image.done,
            [
                "break networks:no_way_out/public",
                "unroute public",
                "ask networks:no_way_out/public",
                "mend networks:no_way_out/public",
                "lookup 192.0.2.1 public -",
                "unrule public r0",
                "ask networks:no_way_out/public",
                "rule public",
                "ask networks:no_way_out/public",
                "unrule public range",
                "ask networks:no_way_out/public",
                "ask networks:no_way_out/public",
                "rule public",
                "ask networks:no_way_out/public",
                "up-first public",
                "ask networks:no_way_out/public",
            ]
        );
        assert!(done.lost.is_empty(), "{:?}", done.lost);
        assert_eq!(done.took.len(), 5, "{:?}", done.took);
        assert_eq!(
            done.took[0],
            "public under develop's form and the site's routes alone: held"
        );
        assert!(
            done.took[1].starts_with("arriving: 192.0.2.1 from 198.19.2.1 on public by uplink")
        );
        assert!(
            done.took[2].starts_with("public without its r0 rule: failed, 10.100.0.1 by public"),
            "{}",
            done.took[2]
        );
        assert!(
            done.took[3].starts_with("public without its range rule: failed, 198.19.2.1 by uplink")
                && done.took[3].contains(
                    "; its lease lost at its renewal: failed, 198.19.2.1 by uplink through"
                ),
            "{}",
            done.took[3]
        );
        assert_eq!(done.took[4], "public up before the way out: held");
        assert!(done.said.contains("its own network"), "{}", done.said);
    }

    /// Verifies: REQ-NET-875. Technique: error guessing. Oracle: specification.
    /// The range's rule taken away and the lease outliving it -- no rule then
    /// shown needed --, the claim not holding once brought up before the way
    /// out, and a profile that could not be: each lost.
    #[test]
    fn a_lease_that_outlives_its_range_s_rule_and_a_claim_that_falls_up_first_are_lost() {
        let held = Held::of(&format!("{PUBLIC_HELD}TESTD summary 1\n"), "", "");
        let g1 =
            "TESTD failed networks:no_way_out/public [networks.range:9]\t198.19.2.1 by uplink\n";
        let failed_first = "TESTD failed networks:no_way_out/public [networks.range:9]\t192.0.2.1 by \
                        public through 198.19.2.1, where it is routed by uplink, the way out\n";
        let mut image = Scripted::saying(&[
            "TESTD broke networks:no_way_out/public\n",
            "TESTD unrouted public\n",
            PUBLIC_HELD,
            "TESTD mended networks:no_way_out/public\n",
            "TESTD looked-up 192.0.2.1 from 198.19.2.1 on public\tno link\n",
            "TESTD unruled public r0\tthe profile's rules hold 0 rule(s) r0 names\n",
            "TESTD unruled public range\n",
            g1,
            "TESTD ruled public\n",
            PUBLIC_HELD,
            "TESTD upped-first public\n",
            failed_first,
        ]);
        let mut prober = Scripted::saying(&[
            "TESTD probed lease site\n",
            "TESTD probed lease plain\n",
            "TESTD probed lost public\tthe machine asked the DHCP server for no lease anew within \
         120 s: it kept the one it held\n",
        ]);
        let done = super::aside((&mut image, &mut prober), &held).expect("asked");
        assert_eq!(done.lost.len(), 2, "{:?}", done.lost);
        assert!(
            done.lost[0]
                .1
                .starts_with("its lease outlived its range's rule taken away: the machine asked"),
            "{:?}",
            done.lost
        );
        assert!(
            done.lost[1]
                .1
                .ends_with("once brought up before the way out"),
            "{:?}",
            done.lost
        );
        assert!(
            done.took.iter().any(|took| took.ends_with(
                "; its lease kept: the machine asked the DHCP server for \
                                         no lease anew within 120 s: it kept the one it held"
            )),
            "{:?}",
            done.took
        );
        // A profile NetworkManager would not bring up in that order: lost.
        let mut image = Scripted::saying(&[
            "TESTD broke networks:no_way_out/public\n",
            "TESTD unrouted public\n",
            PUBLIC_HELD,
            "TESTD mended networks:no_way_out/public\n",
            "TESTD looked-up 192.0.2.1 from 198.19.2.1 on public\tno link\n",
            "TESTD unruled public r0\tnone\n",
            "TESTD unruled public range\tnone\n",
            "TESTD upped-first public\tnmcli connection up public: no such profile\n",
            PUBLIC_HELD,
        ]);
        let mut prober =
            Scripted::saying(&["TESTD probed lease site\n", "TESTD probed lease plain\n"]);
        let done = super::aside((&mut image, &mut prober), &held).expect("asked");
        assert_eq!(
            done.lost,
            [(
                "networks:no_way_out/public".to_owned(),
                "not brought up before the way out: nmcli connection up public: no such profile"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-NET-875, REQ-NET-876. Technique: error guessing. Oracle: specification.
    /// A served network's forwarded packet looked up before the side network's
    /// own; an answer that judges nothing said as such; and a profile not
    /// brought up again after its rule was taken away: lost.
    #[test]
    fn a_profile_not_brought_up_again_is_lost_and_a_served_network_looked_up_first() {
        let served = "TESTD ok networks:served/lan [networks.role:30]\n";
        let held = Held::of(&format!("{PUBLIC_HELD}{served}TESTD summary 2\n"), "", "");
        let unjudged = "TESTD unjudged networks:no_way_out/public [networks.range:9]\tnot asked\n";
        let mut image = Scripted::saying(&[
            "TESTD broke networks:no_way_out/public\n",
            "TESTD unrouted public\n",
            PUBLIC_HELD,
            "TESTD mended networks:no_way_out/public\n",
            "TESTD looked-up 192.0.2.1 from 192.168.60.2 on lan by uplink through 10.100.0.1, \
         table 254's 0.0.0.0/0 at 100\n",
            "TESTD looked-up 192.0.2.1 from 198.19.2.1 on public\tno link\n",
            "TESTD unruled public r0\n",
            unjudged,
            "TESTD ruled public\tnmcli connection up public: no such profile\n",
            PUBLIC_HELD,
            "TESTD unruled public range\tnone\n",
            "TESTD upped-first public\n",
            PUBLIC_HELD,
        ]);
        let mut prober =
            Scripted::saying(&["TESTD probed lease site\n", "TESTD probed lease plain\n"]);
        let done = super::aside((&mut image, &mut prober), &held).expect("asked");
        assert_eq!(
            image.done[4..6],
            ["lookup 192.0.2.1 lan -", "lookup 192.0.2.1 public -"]
        );
        assert_eq!(
            done.lost,
            [(
                "networks:no_way_out/public".to_owned(),
                "its profile not brought up again: nmcli connection up public: no such profile"
                    .to_owned()
            )]
        );
        assert!(
            done.took
                .iter()
                .any(|took| took.starts_with("forwarded from lan: 192.0.2.1 from")),
            "{:?}",
            done.took
        );
        assert!(
            done.took
                .iter()
                .any(|took| took
                    .starts_with("public without its r0 rule: not judged: TESTD unjudged")),
            "{:?}",
            done.took
        );
    }

    /// Verifies: REQ-NET-876. Technique: error guessing. Oracle: specification.
    #[test]
    fn a_side_network_s_claim_that_falls_under_the_site_s_routes_is_lost() {
        // Error guessing: the claim fails under develop's form though the
        // site's routes make no way out -- lost meanwhile; a profile with no
        // rule of a range has none taken, said; a claim that does not hold
        // once its profile is up again is lost. Oracle: the brief.
        let storage = "TESTD ok networks:no_way_out/storage [networks.address:20]\n";
        let held = Held::of(&format!("{storage}TESTD summary 1\n"), "", "");
        let failed = "TESTD failed networks:no_way_out/storage [networks.address:20]\t192.0.2.1 by \
                  storage through 10.101.0.1, table 254's 128.0.0.0/1 at 101, where it is \
                  routed by uplink, the way out\n";
        let mut image = Scripted::saying(&[
            "TESTD broke networks:no_way_out/storage\n",
            "TESTD unrouted storage\n",
            failed,
            "TESTD mended networks:no_way_out/storage\n",
            "TESTD looked-up 192.0.2.1 from 10.101.0.1 on storage\tno link\n",
            "TESTD unruled storage r0\n",
            failed,
            "TESTD ruled storage\n",
            failed,
            "TESTD unruled storage range\tthe profile's rules hold 0 rule(s) range names\n",
            "TESTD upped-first storage\n",
            storage,
        ]);
        let mut prober =
            Scripted::saying(&["TESTD probed lease site\n", "TESTD probed lease plain\n"]);
        let done = super::aside((&mut image, &mut prober), &held).expect("asked");
        assert_eq!(done.lost.len(), 2, "{:?}", done.lost);
        assert!(
            done.lost[0].1.ends_with(
                "under develop's form and the site's routes alone, which make no way out"
            ),
            "{:?}",
            done.lost
        );
        assert!(
            done.lost[1]
                .1
                .ends_with("once its profile was brought up again"),
            "{:?}",
            done.lost
        );
        assert!(
            done.took.contains(
                &"storage without its range rule: none taken, the profile's rules hold 0 rule(s) \
              range names"
                    .to_owned()
            ),
            "{:?}",
            done.took
        );
        // The breaker's own route not taken away: nothing was asked of the
        // lease's, and that is lost, whatever the claim answered.
        let mut image = Scripted::saying(&[
            "TESTD broke networks:no_way_out/storage\n",
            "TESTD unrouted storage\tno device of it\n",
            storage,
            "TESTD mended networks:no_way_out/storage\n",
            "TESTD looked-up 192.0.2.1 from 10.101.0.1 on storage\tno link\n",
            "TESTD unruled storage r0\tnone\n",
            "TESTD unruled storage range\tnone\n",
            "TESTD upped-first storage\n",
            storage,
        ]);
        let mut prober =
            Scripted::saying(&["TESTD probed lease site\n", "TESTD probed lease plain\n"]);
        let done = super::aside((&mut image, &mut prober), &held).expect("asked");
        assert!(
            matches!(&done.lost[..], [(_, why)]
                if why == "the route its breaker adds was not taken away: no device of it"),
            "{:?}",
            done.lost
        );
        // No claim of a network that is no way out held: nothing asked.
        let mut silent = Scripted::saying(&[]);
        let mut quiet = Scripted::saying(&[]);
        let none =
            super::aside((&mut silent, &mut quiet), &held_by_a_router()).expect("nothing to ask");
        assert!(none.took.is_empty() && silent.done.is_empty() && quiet.done.is_empty());
    }

    /// Verifies: REQ-NET-873, REQ-NET-876. Technique: partition. Oracle: specification.
    /// A packet forwarded from a network the machine serves, under the hostile
    /// leases, by the way out is said; by a network that is no way out, or
    /// not looked up, the served network's claim is lost.
    #[test]
    fn a_packet_forwarded_from_a_served_network_by_a_network_aside_is_lost() {
        let served = "TESTD ok networks:served/lan [networks.role:30]\n";
        let held = Held::of(&format!("{PUBLIC_HELD}{served}TESTD summary 2\n"), "", "");
        let asides = [("networks:no_way_out/public".to_owned(), "public".to_owned())];
        for (looked, lost) in [
            (
                "TESTD looked-up 192.0.2.1 from 192.168.60.2 on lan by uplink through 10.100.0.1, \
             table 254's 0.0.0.0/0 at 100\n",
                None,
            ),
            (
                "TESTD looked-up 192.0.2.1 from 192.168.60.2 on lan by public through 198.19.2.1, \
             table 2000's 128.0.0.0/1 at 103\n",
                Some("a packet forwarded from lan leaves by public, which is no way out: "),
            ),
            (
                "TESTD looked-up 192.0.2.1 from a host of it on lan\tno link lan to arrive on\n",
                Some("a packet forwarded from lan not looked up: no link lan to arrive on"),
            ),
        ] {
            let mut image = Scripted::saying(&[looked]);
            let mut out = super::Aside::default();
            super::forwarded_from(
                &mut image,
                ("networks:served/lan", "lan"),
                &asides,
                &mut out,
            )
            .expect("asked");
            assert_eq!(image.done, ["lookup 192.0.2.1 lan -"]);
            assert!(
                out.took[0].starts_with("forwarded from lan: 192.0.2.1 from"),
                "{:?}",
                out.took
            );
            match lost {
                None => assert!(out.lost.is_empty(), "{:?}", out.lost),
                Some(why) => assert!(
                    out.lost.len() == 1
                        && out.lost[0].0 == "networks:served/lan"
                        && out.lost[0].1.starts_with(why),
                    "{:?}",
                    out.lost
                ),
            }
        }
        assert_eq!(
            super::served_networks(&held.every),
            [("networks:served/lan".to_owned(), "lan".to_owned())]
        );
    }
}
