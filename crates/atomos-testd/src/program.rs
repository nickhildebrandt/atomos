// SPDX-License-Identifier: Apache-2.0

//! The daemon's run: the command its tree read ([`atomos_testd::command_line`])
//! run with the values the tree read -- `verify`, the claims answered and
//! the daemon's line served, or one of the commands it is run again as.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{FromArgument, Invocation, USAGE, Unreadable};
use atomos_monotonic::Monotonic;
use atomos_test_answer::THE_ATTACK_ROUND;
use atomos_test_world::claim;
use atomos_testd::command_line::{self, Hexadecimal, Parsed};

use crate::answer::Asking;
use crate::{
    accessibility_bus, alone, answer, asked, attacks, breaking, confinement, credentials, devices,
    dhcp, dns, draft_writes, early, endurance, evidence, fill, fixtures, full, horizon, ingress,
    io_uring, journal, manager, mapping, measured, memory, network_state, nts, opened_beneath,
    opening, page, page_asked, pam_asks, probe, profiles, provider, quorum, radios, read_cost,
    reloaded, resident_pages, resolver, rest_trace, rounds, scanners, service_manager, settling,
    signer, sockets, ssh, systemd, taken, threads, tls, tracked, transcript, undumpable, units,
    unsynchronised, usurped, warned, way, woken, write_execute, written,
};

/// Where the build puts the claims.
const CLAIMS: &str = "/usr/lib/atomos/expectations";

/// The claims a run leaves out (Q-187), a claim's id a line: the system
/// credential `atomos test` hands the machine through its firmware, which
/// systemd keeps here.
const LEFT_OUT: &str = "/run/credentials/@system/atomos.left-out";

/// The claims a test knows fail where it boots the machine -- a world it
/// does not stand for, another TPM than the one its key is sealed to; a
/// partner it boots later defers the round instead ([`DEFERRED`]) -- each an id, or the
/// beginning of ids ending in `/` or `:`, apart by spaces or lines, read by
/// the rule the test checks them by ([`atomos_test_world::selection`]): a
/// system credential, as [`LEFT_OUT`] is. Each is asked and said as any
/// other, and only not waited for while the machine settles, which a claim
/// that cannot hold there would hold up to the end every round.
const FAILING: &str = "/run/credentials/@system/atomos.failing";

/// Whether this start asks the attack round (decision 0152): the system
/// credential `atomos.attacks`, whatever it holds, as [`LEFT_OUT`] is
/// handed -- by `atomos test` to the machine it tests, and by a test to
/// the machine it asks the attacks of. On any other start each attack is
/// said to be that round's, and none is made: an attack freezes, kills or
/// starves the workload, and a round of them takes the machine's memory and
/// processor for half a minute and more, which every other claim of the
/// start, and every test that watches it, would meet.
const ATTACKING: &str = "/run/credentials/@system/atomos.attacks";

/// Whether this start asks no round of its own, only what it is asked on
/// its line (decision 0277 §3): the system credential `atomos.unasked`,
/// whatever it holds, as [`ATTACKING`] is handed -- by `atomos test` to a
/// test of steps' world whose machines started from the images its first
/// boot did, whose round answered every claim already. Its daemon says it
/// asked nothing, at once, and is the world's on its line.
const UNASKED: &str = "/run/credentials/@system/atomos.unasked";

/// What a test's step reads the journal's end by: journald's own
/// `journalctl`.
const JOURNAL: &str = journal::JOURNALCTL;

/// What restarts a unit for a test's step, as an operator does: systemd's
/// own `systemctl`, on the machine's manager.
const RESTART: &dyn Fn(&str) -> Result<(), String> =
    &|unit| systemd::restarted(systemd::MACHINE, "systemctl", unit);

/// What reboots the machine on the line's `reboot`, as an operator does:
/// systemd's own `systemctl`, on the machine's manager.
const REBOOT: &[&str] = &["systemctl", "reboot"];

/// Whether the start's round waits until the line asks it (docs/boot/testd.md,
/// "Asked on its line"): the system credential `atomos.deferred`, whatever it
/// holds, as [`ATTACKING`] is -- handed by a test whose machine claims what
/// another machine it starts later answers for, a bond's partner, so that
/// every claim is asked once that machine stands ([`asked::deferred`]).
const DEFERRED: &str = "/run/credentials/@system/atomos.deferred";

/// How long `systemctl reboot` is given to hand the reboot to systemd, which
/// is all it does before it returns.
const REBOOTING: std::time::Duration = std::time::Duration::from_secs(30);

/// Where this machine is read out: its network -- its connection table
/// among it -- and what each of its parts held at most.
const READ_FROM: (&network_state::Network<'static>, &memory::Machine<'static>) =
    (&network_state::MACHINE, &memory::MACHINE);
/// `verify [CLAIMS]`: every claim of the file at `path` answered, broken and
/// mended where the boot asks it, the machine handed probed, and then the
/// daemon's line served -- 0 where every claim, the breaking run and the
/// probe held.
fn verify(path: &str) -> ExitCode {
    // A line made to warn, where the test handed one: said before the
    // daemon's first line, inside the start's window (roadmap M22.420).
    warned::said(
        std::path::Path::new(warned::WARNED),
        &mut atomos_journal::Process,
    );
    // Every line the daemon says from here on is a record of its
    // transcript too, where whoever runs the machine gave it the port:
    // made here, once, and handed to whatever says a line.
    let transcript = transcript::Transcript::begun();
    // The machine's boot, read before the daemon does anything: its unit is
    // ordered after the target the machine starts into (`measured`).
    let measuring = measured::Measuring::started(measured::Places::machine());
    // Everything the daemon starts runs at any process's weight, though the
    // daemon itself is out of the out-of-memory killer's reach: started
    // through itself, as `weighed` (the flagship's breaking run of
    // 2026-12-27).
    answer::weighing();
    // Whether the start asks no round of its own, and whether its round waits
    // for the line: read before anything is done, since together they ask
    // nothing ([`asked_of`]).
    let unasked = std::path::Path::new(UNASKED).exists();
    let handed_deferred = std::path::Path::new(DEFERRED).exists();
    let contents = match asked_of(path, unasked, handed_deferred) {
        Ok(contents) => contents,
        Err(nothing) => {
            transcript.say(&atomos_error::said(&nothing));
            return ExitCode::FAILURE;
        }
    };

    // The machine's early bound of tasks, read before any claim reloads
    // systemd and makes every bound anew (roadmap M4.231).
    transcript.say(&early::said(
        &early::on_the_machine,
        std::path::Path::new(early::GROUPS),
    ));
    // What the start wrote beside the image, before anything is asked
    // (STD-STRUCT-27): what a claim does after is the test's.
    written::record_the_start();
    let (mut claims, unreadable) = claim::read(&contents);
    claim::leave_out(
        &mut claims,
        &std::fs::read_to_string(LEFT_OUT).unwrap_or_default(),
    );
    // What a prober was handed, read -- and its DHCP client's scripts
    // written -- before a thread of the round below forks (§5d rule 36).
    let handed = probe::handed();
    let failing = std::fs::read_to_string(FAILING).unwrap_or_default();
    // A test's steps, and each step, are the run's to ask, one by one in the
    // test's own world (decision 0277 §3): never in a round, nor broken in
    // the breaking run.
    let rounded = rounds::in_rounds(&claims);
    // Each operator's test asked with the files it places in place, placed
    // just before and removed after (roadmap M3.151). What coming up took is
    // said by the machine under test, never by the prober, whose machine is
    // the test's own (`measured`).
    let attacking = std::path::Path::new(ATTACKING).exists();
    // Each attack made once the machine is back as it was before the
    // round's first (decision 0152).
    let attacks = attacks::Round::begun();
    // A start whose cluster's other members are all gone, as the start
    // before was told on its line: none of the cluster's claims asked, each
    // said so (decision 0148, amended 2026-12-27).
    let say = |line: &str| transcript.say(line);
    let alone = alone::this_start(&alone::MACHINE, &say);
    // The machine under test's round, where its test defers it, once the
    // line asks it -- a prober's never: it is asked on its own line. A start
    // deferred says nothing of what coming up took, which would hold the
    // test's wait.
    let under_test = matches!(handed, Ok(None));
    let told = under_test && handed_deferred;
    let (deferred, opened) =
        asked::deferred(told, told.then(asked::opened).flatten(), asked::pause, &say);
    let (held, failed) = first_round(
        &rounded,
        (&unreadable, &failing, attacking, unasked),
        (&Monotonic, taken::Watch::machine()),
        alone::asking(
            alone,
            |unit| alone::ordered_after(&alone::MACHINE, unit),
            attacks.asking(fixtures::asked),
        ),
        units::in_full,
        (under_test && !deferred).then_some(&measuring),
        &say,
    );
    // The journal on the console again, where the round took it off for its
    // attacks (measurement 0491), and said.
    attacks.ended_said(&say);

    // Asked for on this boot: every claim that held, broken, asked again, and
    // mended (Q-230) -- at once, or once told to on the daemon's line, where it
    // has one, so that a prober can finish asking first.
    let breakers = std::fs::read_to_string(breaking::BREAKERS).unwrap_or_default();
    let broke = !breaking::asked()
        || asked::present()
        || breaking::run_over(&rounded, &held, &breakers, systemd::MACHINE, &transcript);

    // A machine handed another machine's claims, networks and wires is the
    // prober on the other end of them (Q-144): it asks what that machine
    // could only say was asked elsewhere.
    let probed = probe::probed(
        handed,
        |handed| probe::run_handed(handed, &transcript),
        &transcript,
    );

    // Asked on its line, where whoever runs the machine has one to the
    // daemon: a round of its own each time -- the machine after something was
    // done to it -- the breaking run, and one claim broken and mended while a
    // prober asks it -- and the long run's resources sampled and judged by
    // their slope, which its own module answers (Q-266, roadmap M0.138).
    let mut line = Line {
        rounds: 1,
        claims: &claims,
        rounded: &rounded,
        held: &held,
        failing: &failing,
        breaking: &breakers,
        one_by_one: breaking::OneByOne::new(&breakers, systemd::MACHINE),
        stepping: asked::Stepping::default(),
        journal: JOURNAL,
        restart: RESTART,
        reboot: REBOOT,
        nmcli: crate::routes::NETWORK_MANAGER,
        alone: &alone::MACHINE,
        transcript: &transcript,
    };
    asked::serve(
        opened,
        reloaded::serving(
            &transcript,
            endurance::serving(&transcript, |command| {
                on_the_line(command, &mut line);
            }),
        ),
    );
    if failed == 0 && probed && broke {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What the daemon keeps between the commands of its line ([`on_the_line`]).
struct Line<'a> {
    /// How many rounds were asked, the first at the start among them.
    rounds: u32,
    /// Every claim of the machine.
    claims: &'a [claim::Claim],
    /// Those its rounds ask: a test's steps, and each step, are the run's to
    /// ask one by one (decision 0277 §3).
    rounded: &'a [claim::Claim],
    /// Which of those held at the first round.
    held: &'a [bool],
    /// The claims the test says fail where it runs.
    failing: &'a str,
    /// The breakers handed.
    breaking: &'a str,
    /// One claim broken and mended while a prober asks it.
    one_by_one: breaking::OneByOne<'a>,
    /// What a test's steps asked before, kept for those after (decision 0277
    /// §3).
    stepping: asked::Stepping,
    /// What a step reads the journal's end by.
    journal: &'a str,
    /// What restarts a unit for a step.
    restart: &'a dyn Fn(&str) -> Result<(), String>,
    /// What reboots the machine, a program and its arguments.
    reboot: &'a [&'a str],
    /// The program NetworkManager is asked through.
    nmcli: &'a str,
    /// What marks a start alone, and reads a unit's state and start.
    alone: &'a alone::Machine<'a>,
    /// What the daemon says its lines into.
    transcript: &'a transcript::Transcript,
}

/// What `command` does to the profile of a network that is no way out
/// through NetworkManager's `nmcli` -- a rule or its own routes taken
/// away, the profile brought up again, or brought up before the way out's -- as its reply's
/// word, what it names and how it went; none for another command.
fn aside(
    command: &asked::Command,
    nmcli: &str,
) -> Option<(&'static str, String, Result<(), String>)> {
    Some(match command {
        asked::Command::Unrule(network, rule) => (
            "unruled",
            format!("{network} {}", rule.word()),
            crate::routes::unrule(nmcli, network, *rule),
        ),
        asked::Command::Unroute(network) => (
            "unrouted",
            network.clone(),
            crate::routes::unroute(nmcli, network),
        ),
        asked::Command::Rule(network) => (
            "ruled",
            network.clone(),
            crate::routes::rule(nmcli, network),
        ),
        asked::Command::UpFirst(network) => (
            "upped-first",
            network.clone(),
            crate::routes::up_first(nmcli, network),
        ),
        _ => return None,
    })
}

/// The daemon's answer to `command` on its line, where whoever runs the
/// machine has one to the daemon: a round of its own each time -- the
/// machine after something was done to it -- the breaking run, one claim
/// broken and mended while a prober asks it, and a test's steps.
fn on_the_line(command: asked::Command, line: &mut Line<'_>) {
    match command {
        asked::Command::Round => {
            line.rounds += 1;
            line.transcript.say(&format!("TESTD round {}", line.rounds));
            // A round on the line is no start: its attacks are not made
            // again.
            let _ = round(
                line.rounded,
                (&[], line.failing, false),
                (&Monotonic, taken::Watch::machine()),
                fixtures::asked,
                units::in_full,
                None,
                &|said: &str| line.transcript.say(said),
            );
        }
        asked::Command::Breaking if breaking::asked() => {
            let _ = breaking::run_over(
                line.rounded,
                line.held,
                line.breaking,
                systemd::MACHINE,
                line.transcript,
            );
        }
        // An act among a test's steps, and the mark before each.
        asked::Command::Step(step) => {
            line.transcript
                .say(&line.stepping.answered(step, line.journal, line.restart));
        }
        // Broken: said with the outcome its fault makes of the claim, which
        // whoever asks it holds its answer to (M3.226).
        asked::Command::Break(id) => line.transcript.say(&said_broken(
            &id,
            line.one_by_one
                .broke(line.claims, &id)
                .map(|outcome| (outcome, line.one_by_one.another(&id))),
        )),
        asked::Command::Mend(id) => {
            reply("mended", &id, line.one_by_one.mended(&id), line.transcript);
        }
        // Started again cleanly, as an operator would: the daemon answers
        // on the way up as at the first boot. Said first, as nothing is
        // after.
        asked::Command::Reboot => rebooted(line.reboot, line.transcript),
        // Started again so, its next start marked as one whose cluster's
        // other members are gone; where the mark is not set, said, and not
        // started again.
        asked::Command::Alone => match alone::marked(line.alone) {
            Ok(()) => rebooted(line.reboot, line.transcript),
            Err(why) => line.transcript.say(&format!("TESTD alone failed\t{why}")),
        },
        // Whether the other voters keep the quorum without this one, once
        // another member that was stopped goes on, waited for whole
        // (decision 0148, amended 2026-12-26).
        asked::Command::Quorum => reply("quorum", "whole", quorum::whole(), line.transcript),
        // A unit's state, and its start waited for: what is read of k3s
        // while its cluster's other members are gone, and once one is back
        // (decision 0148, amended 2026-12-27).
        asked::Command::State(unit) => line.transcript.say(&alone::state(line.alone, &unit)),
        asked::Command::Ready(unit) => {
            reply(
                atomos_test_answer::READY,
                &unit,
                alone::ready(line.alone, &unit),
                line.transcript,
            );
        }
        // Its access points, on a machine that joins a WLAN: off the air,
        // and on it again.
        asked::Command::Aired(on) => reply(
            "air",
            if on { "on" } else { "off" },
            radios::aired(on),
            line.transcript,
        ),
        // Each place it writes to full, and emptied again (Q-265).
        asked::Command::Full => full::fill_each(line.transcript),
        // Which way out the world is reached by now (Q-272).
        asked::Command::Way(address) => way::tell(address, line.transcript),
        // A rule of a network that is no way out taken away alone, and its
        // profile brought up again (the study leasewayout's breakers); a
        // route the kernel finds, measured.
        asked::Command::Unrule(..)
        | asked::Command::Unroute(_)
        | asked::Command::Rule(_)
        | asked::Command::UpFirst(_) => {
            if let Some((word, id, came)) = aside(&command, line.nmcli) {
                reply(word, &id, came, line.transcript);
            }
        }
        asked::Command::Lookup(destination, arriving) => {
            line.transcript.say(&crate::routes::looked(
                destination,
                arriving
                    .as_ref()
                    .map(|(link, source)| (link.as_str(), *source)),
            ));
        }
        // What woke a unit over a span of the machine's own time
        // (measurement 0373), said once the span is out.
        asked::Command::Woken(unit, seconds) => line.transcript.say(&woken::said(
            &unit,
            woken::measured(
                std::path::Path::new(woken::UNITS),
                std::path::Path::new(woken::PROCESSES),
                &unit,
                seconds,
                woken::paused,
            ),
        )),
        // One claim asked once, as the round asks it: what a link carries
        // while a way out is gone (Q-274).
        asked::Command::Ask(id) => {
            asked_once(line.claims, &id, line.stepping.marked(), line.transcript);
        }
        // What one call answers -- what the machine holds, read out: how
        // full its connection table is, around a flood (measurement 0097),
        // and what each part held at most, once a test asked everything of it
        // (decision 0099), and an app opened as a person opens it, its
        // moments and what it holds (D-20261227-1526-4) -- said; the
        // prober's commands, the breaking run on a boot that asks for none,
        // the long run's sampling and a lease's name asked again once the
        // resolver was reloaded, which their own modules answered before
        // this, nothing.
        asked => line
            .transcript
            .say(&asked::answered(&asked, READ_FROM, &opening::MACHINE)),
    }
}

/// The machine started again, cleanly, by `reboot` -- a program and its
/// arguments, as `systemctl reboot` ([`REBOOT`]): said first, as nothing is
/// after -- or, where it did not, why.
fn rebooted(reboot: &[&str], transcript: &transcript::Transcript) {
    transcript.say("TESTD rebooting");
    match answer::output_within(reboot, REBOOTING) {
        Ok(ran) if ran.worked => {}
        Ok(ran) => transcript.say(&format!("TESTD rebooting failed\t{}", ran.said.trim())),
        Err(why) => transcript.say(&format!("TESTD rebooting failed\t{why}")),
    }
}

/// The command `invocation` names, run: how it ended. An invocation its
/// tree would never give -- no command, or a value of a type the tree does
/// not read it as -- ends with the usage status, said why on standard
/// error.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn run(invocation: &Invocation) -> ExitCode {
    match ran(invocation) {
        Ok(ended) => ended,
        Err(why) => {
            eprintln!("{}: {why}", invocation.command().name);
            ExitCode::from(USAGE.status)
        }
    }
}

/// The one word the operand at `place` took, read as `T`.
///
/// # Errors
///
/// No word, or one `T` does not read: an invocation the tree never gives.
pub(crate) fn one<T: FromArgument>(invocation: &Invocation, place: usize) -> Result<T, Unreadable> {
    invocation
        .operand::<T>(place)?
        .into_iter()
        .next()
        .ok_or_else(|| Unreadable::because("no word"))
}

/// The words the operand at `place` took, one at least, read as `T`: the
/// first apart from the rest.
///
/// # Errors
///
/// No word, or one `T` does not read: an invocation the tree never gives.
fn some<T: FromArgument>(invocation: &Invocation, place: usize) -> Result<(T, Vec<T>), Unreadable> {
    let mut read = invocation.operand::<T>(place)?.into_iter();
    let first = read.next().ok_or_else(|| Unreadable::because("no word"))?;
    Ok((first, read.collect()))
}

/// The word the optional operand at `place` took, if it took one, read as
/// `T`.
fn optional<T: FromArgument>(
    invocation: &Invocation,
    place: usize,
) -> Result<Option<T>, Unreadable> {
    Ok(invocation.operand::<T>(place)?.into_iter().next())
}

/// The IPv4 address the operand at `place` took.
fn address(invocation: &Invocation, place: usize) -> Result<Ipv4Addr, Unreadable> {
    one::<Parsed<Ipv4Addr>>(invocation, place).map(|Parsed(address)| address)
}

/// The address and port the operands at `place` and after it took.
fn endpoint(invocation: &Invocation, place: usize) -> Result<SocketAddrV4, Unreadable> {
    Ok(SocketAddrV4::new(
        address(invocation, place)?,
        one(invocation, place + 1)?,
    ))
}

/// [`run`]'s command, by the names of the commands its path reaches.
fn ran(invocation: &Invocation) -> Result<ExitCode, Unreadable> {
    let path: Vec<&str> = invocation
        .path
        .iter()
        .skip(1)
        .map(|command| command.name)
        .collect();
    for part in [served, asked_of_the_machine, probed, reading_itself] {
        if let Some(ended) = part(&path, invocation)? {
            return Ok(ended);
        }
    }
    Err(Unreadable::because("no command of the tree's"))
}

/// [`ran`]'s command where it is the daemon itself or one of the world's
/// servers and devices the daemon stands up: none where it is another.
fn served(path: &[&str], invocation: &Invocation) -> Result<Option<ExitCode>, Unreadable> {
    Ok(Some(match path {
        ["verify"] => {
            verify(&optional::<String>(invocation, 0)?.unwrap_or_else(|| CLAIMS.to_owned()))
        }
        ["serve-dhcp"] => {
            // How long it hands the address out for, where a number comes
            // first -- else [`dhcp::LEASE`]: no carrier's word is one --, and
            // the routes it says beside its router, where a carrier's word
            // follows ([`dhcp::Routes::read`]): refused before it binds.
            let words = invocation.operand::<String>(5)?;
            let (lease, routes) = match &words[..] {
                [seconds, routes @ ..] if seconds.parse::<u32>().is_ok() => {
                    (seconds.parse().unwrap_or(dhcp::LEASE), routes)
                }
                routes => (dhcp::LEASE, routes),
            };
            let routes = if routes.is_empty() {
                Ok(None)
            } else {
                dhcp::Routes::read(routes).map(Some)
            };
            let device = one::<String>(invocation, 0)?;
            let taken = one::<PathBuf>(invocation, 4)?;
            let (own, given, prefix) = (
                address(invocation, 1)?,
                address(invocation, 2)?,
                one(invocation, 3)?,
            );
            exited(
                "serve-dhcp",
                routes.and_then(|routes| {
                    let offer = dhcp::Offer {
                        own,
                        address: given,
                        prefix,
                        lease,
                        routes,
                    };
                    dhcp::serve(&device, &offer, &taken)
                }),
            )
        }
        ["listen"] => exited(
            "listen",
            probe::crossing::listen(
                address(invocation, 0)?,
                &invocation.operand(1)?,
                invocation.flag(&command_line::IN_CLEAR),
            ),
        ),
        ["serve-dns"] => {
            let certificate = invocation.value::<PathBuf>(&command_line::CERTIFICATE)?;
            let key = invocation.value::<PathBuf>(&command_line::KEY)?;
            answering(
                address(invocation, 0)?,
                &one::<PathBuf>(invocation, 1)?,
                certificate.as_deref().zip(key.as_deref()),
            )
        }
        ["serve-update"] => exited(
            "serve-update",
            provider::serve(
                &one::<String>(invocation, 0)?,
                &one::<PathBuf>(invocation, 1)?,
            ),
        ),
        ["serve-provider"] => exited(
            "serve-provider",
            provider::serving(
                &one::<String>(invocation, 0)?,
                &one::<PathBuf>(invocation, 1)?,
                invocation.flag(&command_line::PROVIDER_ADDRESS),
            )
            .map(provider::Https::serve),
        ),
        ["serve-page"] => exited(
            "serve-page",
            page::serving(
                &one::<String>(invocation, 0)?,
                &one::<PathBuf>(invocation, 1)?,
            )
            .map(provider::Https::serve),
        ),
        // A person's network scanners, stood up where the test's namespace
        // is, and the machine's scan service asked about them as an app
        // asks it (roadmap M22.96).
        ["serve-scanners"] => exited(
            "serve-scanners",
            scanners::serve(
                &one::<String>(invocation, 0)?,
                some(invocation, 1)?,
                std::io::stdin().lock(),
            ),
        ),
        // The world's time servers' requests, handed on to them once the
        // world's clock was set (decision 0132).
        ["serve-time"] => probe::clock::serve_time(
            &invocation
                .operand::<Parsed<Ipv4Addr>>(0)?
                .into_iter()
                .map(|Parsed(address)| address)
                .collect::<Vec<_>>(),
        ),
        // And on a machine that joins a WLAN, the access points the test
        // stands for, before NetworkManager looks for them.
        ["air"] => radios::air(&one::<PathBuf>(invocation, 0)?),
        // The kernel's PPP driven as a PPPoE client drives it, every
        // refusal on the way, in a QEMU test's guest (roadmap M21.7).
        ["attach-ppp"] => probe::ppp::attach_ppp(&one::<String>(invocation, 0)?),
        _ => return Ok(None),
    }))
}

/// [`ran`]'s command where it asks the machine -- its clock, its journal,
/// its scan service, its signer, its kernel, its manager, what reading it
/// costs -- as one of its clients does: none where it is another.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn asked_of_the_machine(
    path: &[&str],
    invocation: &Invocation,
) -> Result<Option<ExitCode>, Unreadable> {
    Ok(Some(match path {
        ["ask-time"] => asking_the_time(address(invocation, 0)?),
        // A clock of the machine's asked over NTS, as a device asks it.
        ["ask-nts"] => exited(
            "ask-nts",
            nts::ask(
                address(invocation, 0)?,
                &one::<String>(invocation, 1)?,
                one(invocation, 2)?,
                &one::<PathBuf>(invocation, 3)?,
            ),
        ),
        ["ask-scanner"] => exited(
            "ask-scanner",
            scanners::asking::ask(
                &scanners::asking::Asked::of(invocation)?,
                &mut std::io::stdout().lock(),
            ),
        ),
        // The device signer asked as one of the test's units asks it
        // (roadmap M4.69): in the moment, after it, for the attestation
        // key and a quote by it, with keys made outside it, or by a unit
        // admitted to nothing.
        ["ask-signer", "early"] => {
            signer::ask(&signer::Mode::Early(one::<PathBuf>(invocation, 0)?))
        }
        ["ask-signer", "attesting"] => {
            signer::ask(&signer::Mode::Attesting(one::<PathBuf>(invocation, 0)?))
        }
        ["ask-signer", "late"] => signer::ask(&signer::Mode::Late(one::<PathBuf>(invocation, 0)?)),
        ["ask-signer", "attest"] => {
            signer::ask(&signer::Mode::Attest(one::<PathBuf>(invocation, 0)?))
        }
        ["ask-signer", "exporter"] => {
            signer::ask(&signer::Mode::Exporter(one::<PathBuf>(invocation, 0)?))
        }
        ["ask-signer", "stranger"] => signer::ask(&signer::Mode::Stranger),
        // What a claim's script reads the journal by: read whole, and a line
        // waited for (`journal`).
        ["journal-cursor"] => journal::cursor_verb(),
        // The journal handed to the harness from the boot's first entry
        // (`handed`), by the test image's copier.
        ["hand-journal"] => crate::handed::hand_verb(&mut std::io::stdout().lock()),
        ["journal-says"] => journal::says_verb(&journal::SaysAsked::of(invocation)?),
        ["read-journal"] => journal::read_verb(&invocation.operand::<String>(0)?),
        // One PAM transaction of the machine's own, authentication and the
        // account, the password on standard input: the test of PAM's
        // fallback (roadmap M4.353).
        ["pam-asks"] => exited(
            "pam-asks",
            pam_asks::asked(&pam_asks::Asked::of(invocation)?),
        ),
        // Whether the kernel lays a helper's layers for a process without
        // privileges (decision 0139).
        ["confinement"] => exited("confinement", confinement::asked(one(invocation, 0)?)),
        // systemd's manager asked through atomos's one client of it, its
        // answers as `systemctl show` writes them (D-20261223-0653).
        ["service-manager", question] => exited(
            "service-manager",
            service_manager::asked(
                atomos_dbus::address::SYSTEM_BUS,
                JOURNAL,
                &service_manager::Question::of(question, invocation)?,
            ),
        ),
        // What reading the system from its slot costs, for a measurement
        // (measurement 0196).
        ["read-cost"] => read_cost::read_cost(&read_cost::Asked::of(invocation)?),
        // Which of the system's files are in memory, and which grew since a
        // snapshot: what the way to sleep read (decision 0400).
        ["resident-pages"] => resident_pages::resident_pages(&one::<PathBuf>(invocation, 0)?),
        // The kernel's clock marked unsynchronised where it stands, never
        // stepped: what `updates:clock_wait_unprivileged` makes the
        // updater's raise wait by.
        [unsynchronised::VERB] => unsynchronised::mark_unsynchronised(&[]),
        // The time service's steerer asked as a synchronising process taken
        // over asks it -- a step ahead, the mark, the keeping at once -- its
        // answers on the standard output.
        [usurped::VERB] => usurped::steer_ahead(
            &[one::<String>(invocation, 0)?],
            &mut std::io::stdout().lock(),
        ),
        _ => return Ok(None),
    }))
}

/// [`ran`]'s command where it probes the machine from outside or attacks
/// it from above its base: none where it is another.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn probed(path: &[&str], invocation: &Invocation) -> Result<Option<ExitCode>, Unreadable> {
    Ok(Some(match path {
        // The ingress program run in a process of its own, which the daemon
        // stops and continues as it runs (`xdp-verdicts`).
        [ingress::STOPPED_RUNS] => {
            let Hexadecimal(frame) = one(invocation, 0)?;
            exited(ingress::STOPPED_RUNS, ingress::stopped_runs(&frame))
        }
        // What a server of the machine's shows a client there (Q-249).
        ["audit-tls"] => {
            let root = one::<String>(invocation, 3)?;
            tls::audit(
                endpoint(invocation, 0)?,
                &one::<String>(invocation, 2)?,
                (root != "-").then(|| Path::new(&root)),
                (one(invocation, 4)?, one(invocation, 5)?),
            )
        }
        // What the machine's SSH server offers a client there.
        ["audit-ssh"] => ssh::audit(endpoint(invocation, 0)?),
        // How the machine's SSH server identifies itself to a client there.
        ["identify-ssh"] => ssh::identify(endpoint(invocation, 0)?),
        // Whether a certificate lasts its horizon (`tls` with `valid_for`),
        // asked from a network and on a machine that asks another.
        ["horizon"] => horizon::verb(
            (&one::<String>(invocation, 0)?, one(invocation, 1)?),
            (
                &one::<String>(invocation, 2)?,
                &one::<PathBuf>(invocation, 3)?,
            ),
            one::<std::num::NonZeroU64>(invocation, 4)?,
            invocation
                .value::<Parsed<i64>>(&command_line::AT)?
                .map(|Parsed(at)| at),
        ),
        // A certificate a project's test has this machine ask of another
        // (`tls` with `by`), by the machine's own client and the prober's
        // judgment.
        ["ask-certificate"] => certificate_asked(invocation)?,
        // How long a connection to the machine takes, as a client waits for
        // it (Q-256).
        ["time-connections"] => probe::timing::time_connections(endpoint(invocation, 0)?),
        // A SYN from a source of the prober's choosing, what answers one,
        // and a flood of them while a client connects beside it.
        ["send-syn"] => probe::forged::send_syn(
            (endpoint(invocation, 0)?, endpoint(invocation, 2)?),
            probe::forged::raw_sender,
        ),
        ["watch-segments"] => probe::forged::watch_segments(
            (endpoint(invocation, 0)?, &invocation.operand::<String>(2)?),
            probe::forged::packet_receiver,
            probe::forged::ANSWERED_WITHIN,
        ),
        // A flood of DHCP discoveries for made-up hardware addresses, sent in
        // the manner its argument says, while a client asks beside it
        // (decision 0086).
        ["flood-discoveries"] => probe::starvation::flood_discoveries(
            one::<atomos_testd::values::Flood>(invocation, 0)?.0,
            probe::starvation::packet_socket,
            (
                &probe::starvation::STARVATION,
                probe::clock::counting(Path::new(probe::clock::PORT)),
            ),
        ),
        // A device's announcements by multicast DNS or SSDP, what the
        // machine's reflector sends a client on another network, and a
        // flood of one device's announcements (roadmap M5.68).
        ["announce"] => exited(
            "announce",
            probe::reflect::announce(
                (one(invocation, 0)?, address(invocation, 1)?),
                &invocation.operand(2)?,
                &probe::reflect::ON_THE_WIRE,
            ),
        ),
        ["hear-reflections"] => exited(
            "hear-reflections",
            probe::reflect::hear_reflections(
                (
                    one(invocation, 0)?,
                    address(invocation, 1)?,
                    address(invocation, 2)?,
                ),
                (
                    std::time::Duration::from_millis(one(invocation, 3)?),
                    &probe::reflect::ON_THE_WIRE,
                ),
                &mut std::io::stdout(),
            ),
        ),
        ["flood-announcements"] => exited(
            "flood-announcements",
            probe::reflect::flood_announcements(
                (address(invocation, 0)?, one(invocation, 1)?),
                &one(invocation, 2)?,
                &probe::reflect::ON_THE_WIRE,
                &mut std::io::stdout(),
            ),
        ),
        // Threads held above a machine's base, up to a most, until stopped:
        // the attack of `exhaustion:thread_bomb` (decision 0152).
        ["hold-threads"] => threads::hold_threads(one(invocation, 0)?),
        // A secret holder of the person's own, undumpable: who may trace a
        // process, its namespace's condition (finding attack-r48-1).
        ["hold-undumpable"] => {
            undumpable::hold_undumpable(invocation.flag(&command_line::OWN_NAMESPACE))
        }
        // Memory no compressor shrinks, filled at memory's speed above a
        // machine's base, its own or a file's of a file system in memory --
        // or as much as it is told to hold and no more: the attack of
        // `exhaustion:memory_bomb` and `memory_files` (decision 0152).
        ["fill-memory"] => fill::fill_memory(
            optional::<PathBuf>(invocation, 0)?.as_deref(),
            invocation.value::<NonZeroUsize>(&command_line::HELD)?,
        ),
        ["flood-syns"] => probe::forged::flood_syns(
            (address(invocation, 0)?, endpoint(invocation, 1)?),
            (probe::forged::raw_sender, probe::forged::packet_receiver),
            &probe::forged::FLOOD.crowded(one(invocation, 3)?),
        ),
        [word @ ("syns-in-its-name" | "initiations-in-its-name")] => in_its_name(word, invocation)?,
        _ => return Ok(None),
    }))
}

/// SYNs (`syns-in-its-name`) or handshake initiations sent in the prober's
/// own name, none completed: what a sender's ceiling may not be spent by
/// (attack-r9-1).
fn in_its_name(word: &str, invocation: &Invocation) -> Result<ExitCode, Unreadable> {
    Ok(if word == "syns-in-its-name" {
        probe::proven::syns_in_its_name(
            (address(invocation, 0)?, endpoint(invocation, 1)?),
            probe::forged::raw_sender,
            &probe::proven::SYNS,
        )
    } else {
        probe::proven::initiations_in_its_name(
            endpoint(invocation, 0)?,
            atomos_syscall_process::random::Source,
            &probe::proven::INITIATIONS,
        )
    })
}

/// `ask-certificate`'s words read, and the certificate they name asked
/// from the machine itself ([`probe::tls::asked_here`]).
fn certificate_asked(invocation: &Invocation) -> Result<ExitCode, Unreadable> {
    Ok(probe::tls::asked_here(
        (&one::<String>(invocation, 0)?, one(invocation, 1)?),
        (
            &one::<String>(invocation, 3)?,
            one::<std::num::NonZeroU64>(invocation, 2)?,
        ),
        invocation.value::<std::num::NonZeroU64>(&command_line::VALID_FOR)?,
        invocation.flag(&command_line::UNTRUSTED),
    ))
}

/// [`ran`]'s command where the tree does not yet declare its words one by
/// one: its words, as they stand, read by the command's own reader -- none
/// where it is another.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn reading_itself(path: &[&str], invocation: &Invocation) -> Result<Option<ExitCode>, Unreadable> {
    let [verb] = path else {
        return Ok(None);
    };
    let verb = *verb;
    let rest = invocation.operand::<String>(0)?;
    Ok(Some(match verb {
        // The system services' AppArmor profiles compiled and loaded in
        // complain mode by the parser a test laid, for their trace (roadmap
        // M4.9).
        "load-profiles" => profiles::load(&rest),
        // A device granted to a container as KubeVirt's virt-handler grants
        // a hotplugged volume (roadmap M11.22).
        "grant-device" => exited(verb, devices::grant(&rest)),
        // The credentials systemd handed the unit it runs in, read by their
        // names and never said: what `updates:quorum_uncredentialed` starts
        // in a unit made as the units that ask a cluster's etcd are.
        credentials::VERB => credentials::read_credentials(&rest),
        // The machine's resolver told over its control socket by atomos's
        // own client: a breaker's zone of a network's view set, given a
        // name's address and taken away, and what the claim that nothing
        // leaves in the clear asks of it (`dns:nothing_in_the_clear`,
        // decision 0313).
        "view-local-zone"
        | "view-local-data"
        | "view-local-zone-remove"
        | "flush-infra"
        | "list-auth-zones" => exited(
            verb,
            resolver::verb(
                verb,
                &rest,
                std::path::Path::new(atomos_unbound_control::SOCKET),
                &mut std::io::stdout(),
            ),
        ),
        // A key held on a virtual keyboard of its own until it is killed:
        // what `abandon` runs (roadmap M22.709).
        opening::HOLD_KEY => exited(
            verb,
            opening::holding(
                &rest,
                std::io::stdin().lock(),
                &mut std::io::stdout().lock(),
            ),
        ),
        // A network's Kea seen to fall silent while the ingress program is
        // held back from it, and to serve again once released; a card of a
        // bond taken off its bus and found again, judged by its own unit;
        // and a VLAN the port does not carry made one in the live program's
        // table, and taken away: `ingress:uncarried`'s breaker.
        verb if ingress::VERBS.contains(&verb) => exited(verb, ingress::verb(verb, &rest)),
        // A page read by atomos's one client beside curl, as the prober
        // asks it from a network (decision 0405's differential).
        "ask-page" => exited(
            verb,
            probe::pages::ask(&rest, &mut std::io::stdout().lock()),
        ),
        // A page a project's test has this machine ask of another (`http`
        // with `by`), by the machine's own client.
        "ask-https" => page_asked::verb(&rest),
        // The device the breaker of `sockets-attributed` makes, whose
        // socket no process holds, and takes away (roadmap M3.170).
        "vxlan" | "unlink" => exited(verb, sockets::unowned::verb(verb, &rest)),
        // A DHCP discovery and request sent tagged with a VLAN's id, as a
        // host on the VLAN sends them, from the card that carries the
        // port's untagged network, and what answers them (roadmap M5.270).
        "ask-from-vlan" => probe::alone::asked_from_vlan(&rest),
        // A desktop's rest traced by the kernel, its wakeups and frames
        // (roadmap M22.456).
        "trace-rest" => rest_trace::trace_rest(&rest, &mut std::io::stdout()),
        // The accessibility bus's name held as a program of the person's
        // holds it, every call to it said (attack-r62-1).
        accessibility_bus::VERB => accessibility_bus::hold(&rest, &mut std::io::stdout()),
        // How long an app's draft takes to be kept, for a measurement
        // (measurement 0494).
        "draft-writes" => draft_writes::draft_writes(&rest),
        // A kernel setting given a value in the namespace the daemon is run
        // in, as the prober sets one in a network's.
        "set-kernel-setting" => exited(
            verb,
            atomos_testd::setting::assigned(
                std::path::Path::new(atomos_testd::setting::ROOT),
                &rest,
            )
            .map_err(|error| atomos_error::said(&error)),
        ),
        // A program the daemon starts, at the weight it is given before it
        // becomes the program: what the daemon starts through itself
        // (`answer::weighing`).
        answer::WEIGHED => exited(verb, answer::weighed_run(&rest).map(|never| match never {})),
        // Whether the kernel's switch refuses `io_uring` to a process,
        // root's or one without privileges (D-20261227-1555-9).
        "io-uring" => exited(verb, io_uring::asked(&rest)),
        // Whether the machine's own files are mapped as the user interface
        // library maps them, and a squashfs of a person's is read instead
        // (decision 0393).
        "mapping" => exited(verb, mapping::asked(&rest, std::io::stdout().lock())),
        // Whether a unit's process may map executable what it wrote
        // (REQ-SEC-37, archreview-r163 R163-3).
        "write-xor-execute" => exited(verb, write_execute::asked(&rest, std::io::stdout().lock())),
        // A directory beneath another opened by `openat2(2)` and name by
        // name with `openat(2)`, each answer said: the breaker of the
        // person's search walking under its unit's whole baseline (roadmap
        // M22.741).
        "opened-beneath" => exited(verb, opened_beneath::asked(&rest)),
        // The child `confinement` asks: the layers named laid as a helper
        // lays them, and the attack named made under them (decision 0139
        // as amended 2026-12-30).
        confinement::WITHIN => exited(verb, confinement::within_asked(&rest)),
        // Whether every unit of root's that may open a local socket is kept
        // from systemd's manager, asked from inside each (decision 0327),
        // and what it reaches, asked there.
        manager::OUT_OF_REACH => exited(verb, manager::out_of_reach(&rest)),
        manager::REACHED => exited(verb, manager::reached(&rest)),
        _ => return Ok(None),
    }))
}

/// How a command the prober runs itself as ended: what `what` could not
/// do, said on its standard error.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn exited(what: &str, came: Result<(), String>) -> ExitCode {
    match came {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{what}: {why}");
            ExitCode::FAILURE
        }
    }
}

/// A line for the journal, through the process's journal (decision 0256),
/// from the line that calls it: what a server the prober runs itself as
/// could not accept, as [`atomos_serving::accepting`] says it, and what
/// placing a test's files did ([`fixtures`]).
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub(crate) fn say(priority: atomos_journal::Priority, line: &str) {
    atomos_journal::record(&atomos_journal::entry::Entry::unidentified(priority, line));
}

/// What a server the prober runs itself as could not accept, and its
/// accepting again, said in `journal` as the messages
/// [`atomos_serving::accepting`] names: the callback its `serve` takes.
pub(crate) fn said_accepting(
    journal: &mut dyn atomos_journal::Journal,
) -> impl FnMut(atomos_journal::Priority, &'static atomos_catalogue::Entry, &str) + '_ {
    move |priority, message, line| journal.say(priority, message, line)
}

/// What came of breaking or mending the claim `id`, answered on the
/// daemon's line ([`said`]).
fn reply(word: &str, id: &str, came: Result<(), String>, transcript: &transcript::Transcript) {
    transcript.say(&said(word, id, came));
}

/// What came of breaking or mending the claim `id`, as the daemon says it:
/// `TESTD <word> <id>`, and after a tab why nothing was, where nothing was.
fn said(word: &str, id: &str, came: Result<(), String>) -> String {
    match came {
        Ok(()) => format!("TESTD {word} {id}"),
        Err(why) => format!("TESTD {word} {id}\t{why}"),
    }
}

/// Why a start asks no claim: what the daemon says instead, `TESTD
/// nothing` and why ([`asked_of`]).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum Unasked {
    /// The start was handed both [`UNASKED`] and [`DEFERRED`].
    #[error(
        "TESTD nothing atomos.unasked and atomos.deferred were both handed: a start that asks \
         no round has none to defer"
    )]
    BothHanded,
    /// The claims' file could not be read: the path alone is said, and
    /// nothing else (docs/boot/testd.md).
    #[error("TESTD nothing {path} could not be read")]
    Unreadable {
        /// The claims' file.
        path: String,
    },
}

/// The claims a start asks, the file at `path` read -- or, where it asks
/// none, what the daemon says instead, `TESTD nothing` and why. Not a failed
/// claim: a machine with no claims on it is a machine nobody asked anything
/// about, and saying that clearly is the answer. Nor does a start handed
/// both [`UNASKED`], `unasked`, and [`DEFERRED`], `deferred`, ask any: the
/// one asks no round of the start, the other defers that round until the
/// line asks it -- together the daemon would wait on its line for a round it
/// would then not ask.
fn asked_of(path: &str, unasked: bool, deferred: bool) -> Result<String, Unasked> {
    if unasked && deferred {
        return Err(Unasked::BothHanded);
    }
    std::fs::read_to_string(path).map_err(|_| Unasked::Unreadable {
        path: path.to_owned(),
    })
}

/// What a start says when it asks no round of its own ([`UNASKED`]): the
/// summary of a round of nothing, whose end whoever runs the machine waits
/// for as for any round's.
const NOTHING_ASKED: &str =
    "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";

/// The start's own round of `claims` ([`round`]) -- unless the start asks
/// none, `unasked`: then nothing is asked, [`NOTHING_ASKED`] is said at
/// once by `say`, and no claim held, none failed.
fn first_round(
    claims: &[claim::Claim],
    (unreadable, failing, attacking, unasked): (&[claim::Error], &str, bool, bool),
    (clock, watch): (&impl atomos_monotonic::Clock, &taken::Watch),
    ask: impl Fn(&claim::Claim, &Asking) -> answer::Answer,
    in_full: InFull,
    measuring: Option<&measured::Measuring>,
    say: &dyn Fn(&str),
) -> (Vec<bool>, usize) {
    if unasked {
        say(NOTHING_ASKED);
        return (vec![false; claims.len()], 0);
    }
    round(
        claims,
        (unreadable, failing, attacking),
        (clock, watch),
        ask,
        in_full,
        measuring,
        say,
    )
}

/// A final answer as it is told, where it is told with more than its asks
/// read -- what a unit said, with a failure of its run
/// ([`units::in_full`]), a test's in tests --: none where it is told as it
/// is.
type InFull = fn(&claim::Claim, &answer::Answer) -> Option<answer::Answer>;

/// What came of breaking the claim `id`, as the daemon says it: `TESTD broke
/// <id> <outcome>` -- the outcome its fault makes of the claim, which whoever
/// asks it holds its answer to (M3.226), and ` another` where its kind has
/// another fault, which the next `break` of it plants -- and after a tab why
/// it was not broken, where it was not.
fn said_broken(id: &str, came: Result<(answer::Outcome, bool), String>) -> String {
    match came {
        Ok((outcome, false)) => format!("TESTD broke {id} {}", outcome.word()),
        Ok((outcome, true)) => format!("TESTD broke {id} {} another", outcome.word()),
        Err(why) => said("broke", id, Err(why)),
    }
}

/// Answer every claim, a line each and a summary -- asking again what the
/// machine does, while it fails, until it has settled ([`settling`]) -- with
/// a line for each line of the claims file that could not be read. Each
/// claim's line is said as soon as its answer is final, so that whoever
/// watches sees every claim as it is answered rather than all of them at the
/// end. The machine is asked by `ask`, within the round's one asking, and
/// settles by `clock`: its own [`answer::asked`] and [`Monotonic`], a
/// test's in tests. A final answer is told as `in_full` tells it, once:
/// what is read only for a final answer is read once, never at each ask. The attacks are a
/// round of their own, after every other claim -- asked where `attacking`,
/// each said to be that round's where not. What the machine's host took
/// while each was asked is read by `watch`, and said first where it failed
/// ([`taken`]). Where `measuring` is given, what
/// coming up took is said just before the summary, its readiness read once
/// every claim is answered ([`measured`]). Each line is said by `say`: the
/// daemon's standard output, a test's list in tests. Which claims held, and
/// how many did not pass: failed, or not judged.
pub(crate) fn round(
    claims: &[claim::Claim],
    (unreadable, failing, attacking): (&[claim::Error], &str, bool),
    (clock, watch): (&impl atomos_monotonic::Clock, &taken::Watch),
    ask: impl Fn(&claim::Claim, &Asking) -> answer::Answer,
    in_full: InFull,
    measuring: Option<&measured::Measuring>,
    say: &dyn Fn(&str),
) -> (Vec<bool>, usize) {
    // One asking, the round's: a claim that runs a unit is answered by its
    // one run while the machine settles (roadmap M19.47).
    let asking = Asking::default();
    for bad in unreadable {
        say(&format!("TESTD failed <line {}>\t{bad}", bad.line()));
    }

    // What a file says does not change while the machine settles; what the
    // machine does may. Only those are asked again, and only while they fail
    // -- and not those the test said fail where it runs. One about what
    // nothing builds yet is never waited for: its answer can only move from
    // `unbuilt` to `ok`, on which no verdict rests (PF-1). It is asked once
    // more as the window kept open for what failed ends, where one is.
    let standing = |answer: &answer::Answer| match answer {
        _ if answer.fails() => settling::Standing::Awaited,
        answer::Answer::Unbuilt(_) => settling::Standing::Provisional,
        _ => settling::Standing::Settled,
    };
    let unsettled = |claim: &claim::Claim, answer: &answer::Answer| {
        claim.live()
            && !atomos_test_world::selection::any_names(failing, &claim.id)
            && standing(answer) != settling::Standing::Settled
    };
    // The operator's own tests are asked once, as the machine has come up:
    // after what it does has settled -- a test asked of another machine of
    // its project, once the networks they share answer it. Every other claim
    // is asked now, and said at once where nothing would change its answer.
    let mut answers: Vec<Option<answer::Answer>> = vec![None; claims.len()];
    // How long each claim's last asking took, and what the machine's host
    // took meanwhile, which its line says.
    let took = std::cell::RefCell::new(std::collections::BTreeMap::new());
    let timed = |index: usize, claim: &claim::Claim| {
        let (begun, started) = (watch.begun(), clock.now());
        let answer = ask(claim, &asking);
        let took_now = clock.now().saturating_duration_since(started);
        let said = asking.timed((took_now, watch.ended(begun)));
        took.borrow_mut().insert(index, said);
        for line in asking.told() {
            say(&line);
        }
        answer
    };
    let told = |index: usize, claim: &claim::Claim, answer: &answer::Answer, before: &str| {
        let (took, hosted) = took.borrow().get(&index).cloned().unwrap_or_default();
        say(&told(claim, answer, (took, &hosted, before), in_full));
    };
    let mut unsettled_answers = Vec::new();
    for (index, claim) in claims.iter().enumerate() {
        if claim.operators() || claim.attack() {
            continue;
        }
        let answer = timed(index, claim);
        if unsettled(claim, &answer) {
            unsettled_answers.push(((index, claim), answer));
        } else {
            told(index, claim, &answer, "");
            answers[index] = Some(answer);
        }
    }
    // What failed of what the machine does, asked again for as long as the
    // machine is given from the end of the pass: a pass on an emulated
    // processor outlasts the whole of it.
    settling::settle(
        &mut unsettled_answers,
        settling::DAEMON_PAUSE,
        clock,
        standing,
        |(index, claim)| Some(timed(*index, claim)),
        |(index, claim), answer, before| told(*index, claim, answer, before),
    );
    for ((index, _), answer) in unsettled_answers {
        answers[index] = Some(answer);
    }
    // What is left: the operator's own tests, asked now; then the attack
    // round, each attack made where this start asks it, and said to be that
    // round's where it does not.
    for (index, claim) in claims.iter().enumerate() {
        if claim.operators() {
            let answer = timed(index, claim);
            told(index, claim, &answer, "");
            answers[index] = Some(answer);
        }
    }
    let answers: Vec<answer::Answer> = claims
        .iter()
        .enumerate()
        .zip(answers)
        .map(|((index, claim), answer)| {
            answer.unwrap_or_else(|| {
                let answer = if attacking {
                    timed(index, claim)
                } else {
                    answer::Answer::elsewhere(THE_ATTACK_ROUND)
                };
                told(index, claim, &answer, "");
                answer
            })
        })
        .collect();

    let held: Vec<bool> = answers.iter().map(answer::Answer::holds).collect();
    let count = |word: &str| {
        answers
            .iter()
            .filter(|answer| answer.word() == word)
            .count()
    };
    let failed = count("failed") + unreadable.len();
    let unjudged = count("unjudged");
    let summary = format!(
        "TESTD summary {} answered, {failed} failed, {} elsewhere, {} unbuilt, {unjudged} unjudged",
        count("ok"),
        count("elsewhere"),
        count("unbuilt")
    );
    for line in measuring.map_or_default(measured::Measuring::said) {
        say(&line);
    }
    say(&summary);
    evidence::said("the round", say);
    sockets::said("the round", claims);
    // What was not judged is not passed: counted with what failed.
    (held, failed + unjudged)
}

/// What `readout` asks the machine for, said: how full the connection table
/// of `network` is, what `network` holds, or what each part of `machine`
/// held at most -- a line each.
pub(crate) fn read_out(
    readout: asked::ReadOut,
    (network, machine): (&network_state::Network<'_>, &memory::Machine<'_>),
) -> String {
    match readout {
        asked::ReadOut::Tracked => format!(
            "{}\t{}",
            tracked::said(tracked::read(network.netfilter)),
            crate::counters::words(network.net)
        ),
        asked::ReadOut::Memory => memory::told(machine).join("\n"),
        asked::ReadOut::Network => network_state::told(network).join("\n"),
        asked::ReadOut::Routes => crate::routes::told(),
    }
}

/// The claim `id` asked once and said, or said to be none of the machine's
/// -- a step's `journal` of the lines since the journal's end was `marked`,
/// where it was, just before the act the step follows.
fn asked_once(
    claims: &[claim::Claim],
    id: &str,
    marked: Option<&str>,
    transcript: &transcript::Transcript,
) {
    match claim::by_id(claims, id) {
        Some(claim) => {
            let (answer, timed) = taken::timed(|| {
                fixtures::ask_since(claim, marked, &|line: &str| transcript.say(line))
            });
            transcript.say(&told(
                claim,
                &answer,
                (timed.took, &timed.hosted, ""),
                units::in_full,
            ));
        }
        None => transcript.say(
            &atomos_test_answer::Answer {
                reason: "not asked: no such claim".to_owned(),
                at: Some(answer::now()),
                ..atomos_test_answer::Answer::new(
                    atomos_test_answer::Speaker::Machine,
                    atomos_test_answer::Verdict::Failed,
                    id,
                    "-",
                )
            }
            .written(),
        ),
    }
}

/// One claim's answer, final, as the daemon says it, asking it having taken
/// `took` and the machine's host having taken `hosted` meanwhile, and told as
/// `in_full` tells it, with what came `before` it while the machine settled
/// ([`settling::held_after`]). The origin travels with the answer: a claim that
/// failed is a line somebody wrote, and the first question is always which
/// one (§6).
fn told(
    claim: &claim::Claim,
    answer: &answer::Answer,
    (took, hosted, before): (std::time::Duration, &taken::Hosted, &str),
    in_full: InFull,
) -> String {
    let full = in_full(claim, answer);
    full.as_ref().unwrap_or(answer).line_after(
        atomos_test_answer::Speaker::Machine,
        claim,
        (None, took, crate::answer::now()),
        hosted,
        before,
    )
}

/// `ask-time ADDRESS`: whether the clock there answers a time request, as
/// a client asks it -- what the prober runs in a network's namespace to ask
/// the machine's clock from there. Where it answers, what it answered --
/// its leap indicator, stratum, mode and length -- is printed on a line of
/// its own, the raw answer the prober's claim is drawn from; and where it
/// does not, how, on a line of its own ([`answer::Failing`]).
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn asking_the_time(address: Ipv4Addr) -> ExitCode {
    match answer::asked_for_the_time(SocketAddrV4::new(address, answer::NTP)) {
        Ok(answered) => {
            println!("{}", answered.written());
            ExitCode::SUCCESS
        }
        // How it failed, on the line the prober reads it from
        // ([`answer::Failing`]), and why beside it.
        Err(unanswered) => {
            println!("{}", unanswered.written());
            eprintln!("{}", unanswered.why);
            ExitCode::FAILURE
        }
    }
}

/// `serve-dns [--certificate=FILE --key=FILE] ADDRESS ZONE`: the world's
/// zone, as the file `zone` holds it, answered at `address` -- over TLS too
/// where the world's certificate and its key are named.
fn answering(address: Ipv4Addr, zone: &Path, certified: Option<(&Path, &Path)>) -> ExitCode {
    let served = std::fs::read_to_string(zone)
        .map_err(|error| format!("{}: {}", zone.display(), atomos_error::said(&error)))
        .and_then(|zone| dns::serve(address, &zone, certified));
    exited("serve-dns", served)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use atomos_arguments::Invocation;
    use atomos_journal::Priority;
    use atomos_journal::message::journal::CONNECTION_NOT_ACCEPTED;
    use atomos_monotonic::{Moved, Now as _};
    use atomos_test_world::claim::{self, Check, Claim};
    use atomos_testd::command_line::COMMAND_LINE;
    use atomos_testkit::command_line::started;

    use crate::answer::{self, Answer, Asking};
    use crate::settling::{DAEMON_PAUSE, SETTLING};

    /// The commands `argv` -- a command line a prober, a breaker or the
    /// daemon itself starts this daemon with, `program` among its words --
    /// reaches by the tree, each by its name, the root's left out: what
    /// follows `program` read as this daemon's words.
    pub(crate) fn reached(argv: &[impl AsRef<str>], program: &str) -> Vec<&'static str> {
        let at = argv
            .iter()
            .position(|word| word.as_ref() == program)
            .expect("the program is started among the words");
        let words: Vec<&str> = argv[at + 1..].iter().map(AsRef::as_ref).collect();
        let invocation = started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
        invocation
            .path
            .iter()
            .skip(1)
            .map(|command| command.name)
            .collect()
    }

    /// How `words`, read by the tree, end when run.
    fn ran(words: &[&str]) -> String {
        let invocation = started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
        format!("{:?}", super::run(&invocation))
    }

    /// An exit code as a test compares it.
    fn exit(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    /// A machine with nothing to mark a start alone by, nor to read a
    /// unit's state or start from: for a line that is asked neither.
    const NOWHERE_ALONE: crate::alone::Machine<'static> = crate::alone::Machine {
        data: "/nonexistent/k3s",
        zfs: "/nonexistent/zfs",
        systemctl: "/nonexistent/systemctl",
        journalctl: "/nonexistent/journalctl",
    };

    /// Verifies: M0.541 (docs/boot/testd.md, "Asked on its line").
    /// Technique: decision table of the two credentials. Oracle: the
    /// specification -- a start handed both `atomos.unasked` and
    /// `atomos.deferred` asks no claim, its file read or not, and says why;
    /// every other combination asks the claims its file holds.
    #[test]
    fn a_start_both_unasked_and_deferred_is_refused_and_says_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let claims = directory.path().join("expectations");
        std::fs::write(&claims, "a claim\n").expect("written");
        let claims = claims.to_str().expect("a path in UTF-8");
        assert_eq!(
            super::asked_of(claims, true, true).map_err(|refused| refused.to_string()),
            Err(
                "TESTD nothing atomos.unasked and atomos.deferred were both handed: a start \
                 that asks no round has none to defer"
                    .to_owned()
            )
        );
        for (unasked, deferred) in [(true, false), (false, true), (false, false)] {
            assert_eq!(
                super::asked_of(claims, unasked, deferred),
                Ok("a claim\n".to_owned()),
                "{unasked} {deferred}"
            );
        }
        let missing = directory.path().join("none");
        let missing = missing.to_str().expect("a path in UTF-8");
        assert_eq!(
            super::asked_of(missing, false, false).map_err(|refused| refused.to_string()),
            Err(format!("TESTD nothing {missing} could not be read"))
        );
    }

    /// Verifies: M3.152 (decision 0277 §3). Technique: partition -- each act
    /// of a test's step, one refused, a mark the journal cannot give, and a
    /// claim broken, mended and asked once that is none of the machine's.
    /// Oracle: the acts the line takes, and the mark it keeps.
    #[test]
    fn the_line_takes_a_step_s_acts_and_refuses_what_is_none_of_the_machine_s() {
        let claims =
            claim::read("links:carries/ber-ham\t4\tlinks.between:3\tpath-is\t/\tdirectory\n").0;
        let restarted = RefCell::new(Vec::new());
        let restart = |unit: &str| {
            restarted.borrow_mut().push(unit.to_owned());
            if unit == "refused.service" {
                Err("refused".to_owned())
            } else {
                Ok(())
            }
        };
        let mut line = super::Line {
            rounds: 1,
            claims: &claims,
            rounded: &claims,
            held: &[true],
            failing: "",
            breaking: "",
            one_by_one: crate::breaking::OneByOne::new("", crate::systemd::MACHINE),
            stepping: crate::asked::Stepping::default(),
            journal: "/nonexistent/journalctl",
            restart: &restart,
            reboot: &["/nonexistent/systemctl", "reboot"],
            nmcli: "/nonexistent/nmcli",
            alone: &NOWHERE_ALONE,
            transcript: &crate::transcript::Transcript::default(),
        };
        for command in [
            crate::asked::Command::Step(crate::asked::StepCommand::Restart("a.service".to_owned())),
            crate::asked::Command::Step(crate::asked::StepCommand::Restart(
                "refused.service".to_owned(),
            )),
            crate::asked::Command::Step(crate::asked::StepCommand::Mark),
            crate::asked::Command::Break("links:carries/ber-muc".to_owned()),
            crate::asked::Command::Mend("links:carries/ber-ham".to_owned()),
            crate::asked::Command::Ask("links:carries/ber-muc".to_owned()),
        ] {
            super::on_the_line(command, &mut line);
        }
        assert_eq!(*restarted.borrow(), ["a.service", "refused.service"]);
        assert_eq!(line.stepping.marked(), None, "no journal, no mark");
        assert_eq!(line.rounds, 1, "no round was asked");
    }

    /// Verifies: docs/boot/testd.md ("Asked on its line"): `ask`, `break`,
    /// `reboot`, `alone`, `state`, `ready`, `quorum`, `air off` and `air
    /// on`, `way`, `woken` and a read-out, each taken by the line on a
    /// machine that is no test image's -- this one. Technique: partition of
    /// the line's commands; the reboot by a stand-in for `systemctl reboot`
    /// that hands it on, one that refuses, and one that is not there; the
    /// start alone marked by a stand-in `zfs`, and by none, which reboots
    /// nothing; a unit's state read by the same stand-in `systemctl`, and
    /// its start by a journal that has it, `echo`. Oracle: the rounds the
    /// line counts, and the stand-in's own record of each reboot and state
    /// asked.
    #[test]
    fn the_line_asks_a_round_reboots_and_takes_each_command_off_a_booted_machine() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (systemctl, log) = (
            directory.path().join("systemctl"),
            directory.path().join("log"),
        );
        atomos_testkit::executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\necho \"$*\" >> {log}\n[ \"$1\" = reboot ] || {{ echo refused >&2; \
                 exit 1; }}\n",
                log = log.display()
            ),
            0o755,
        );
        let systemctl = systemctl.to_str().expect("a path in UTF-8");
        let (reboots, refuses) = ([systemctl, "reboot"], [systemctl, "refuse"]);
        let unasked = |_: &str| -> Result<(), String> {
            panic!("no step restarts a unit here");
        };
        let zfs = directory.path().join("zfs");
        atomos_testkit::executable::write(&zfs, "#!/bin/sh\necho tank/k3s\n", 0o755);
        let marks = crate::alone::Machine {
            zfs: zfs.to_str().expect("a path in UTF-8"),
            systemctl,
            journalctl: "echo",
            ..NOWHERE_ALONE
        };
        let mut line = super::Line {
            rounds: 1,
            claims: &[],
            rounded: &[],
            held: &[],
            failing: "",
            breaking: "",
            one_by_one: crate::breaking::OneByOne::new("", crate::systemd::MACHINE),
            stepping: crate::asked::Stepping::default(),
            journal: "/nonexistent/journalctl",
            restart: &unasked,
            reboot: &reboots,
            nmcli: "/nonexistent/nmcli",
            alone: &marks,
            transcript: &crate::transcript::Transcript::default(),
        };
        // A round of its own: counted, and of no claim here.
        super::on_the_line(crate::asked::Command::Round, &mut line);
        assert_eq!(line.rounds, 2);
        // Rebooted by what reboots the machine; refused by it, and said; and
        // with nothing there to reboot it, said too.
        super::on_the_line(crate::asked::Command::Reboot, &mut line);
        line.reboot = &refuses;
        super::on_the_line(crate::asked::Command::Reboot, &mut line);
        line.reboot = &["/nonexistent/systemctl", "reboot"];
        super::on_the_line(crate::asked::Command::Reboot, &mut line);
        assert_eq!(
            std::fs::read_to_string(&log).expect("the stand-in ran"),
            "reboot\nrefuse\n"
        );
        // Started alone: the mark set, then rebooted; with no `zfs` to set
        // it, said, and not rebooted. A unit's state read by `systemctl`,
        // and its start waited for in the journal.
        line.reboot = &reboots;
        super::on_the_line(crate::asked::Command::Alone, &mut line);
        line.alone = &NOWHERE_ALONE;
        super::on_the_line(crate::asked::Command::Alone, &mut line);
        line.alone = &marks;
        super::on_the_line(
            crate::asked::Command::State("k3s.service".to_owned()),
            &mut line,
        );
        super::on_the_line(
            crate::asked::Command::Ready("k3s.service".to_owned()),
            &mut line,
        );
        assert_eq!(
            std::fs::read_to_string(&log).expect("the stand-in ran"),
            "reboot\nrefuse\nreboot\nshow --property=ActiveState --value k3s.service\n"
        );
        // Each said with why it cannot be here: a boot that asks for no
        // breaking run, no cluster's client, no WLAN the test stands for, a
        // way out to the loopback, a unit with no control group, and the
        // connection table read.
        for command in [
            crate::asked::Command::Breaking,
            crate::asked::Command::Quorum,
            crate::asked::Command::Aired(false),
            crate::asked::Command::Aired(true),
            crate::asked::Command::Way(std::net::Ipv4Addr::LOCALHOST),
            crate::asked::Command::Woken("atomos-none.service".to_owned(), 1),
            crate::asked::Command::ReadOut(crate::asked::ReadOut::Tracked),
        ] {
            super::on_the_line(command, &mut line);
        }
        assert_eq!(line.rounds, 2, "no other round was asked");
    }

    /// Every final answer told as it is: what the round's tests tell.
    fn as_it_is(_: &Claim, _: &Answer) -> Option<Answer> {
        None
    }

    /// The claim `id` of `kind` with `fields`, a test's, at level 3, read
    /// from its line as the daemon reads the claims file: why not, where
    /// the line is no claim.
    pub(crate) fn read(id: &str, kind: &str, fields: &[&str]) -> Result<Claim, String> {
        let line = [id, "3", "tests:1", kind]
            .iter()
            .chain(fields)
            .map(|field| atomos_test_answer::escape(field))
            .collect::<Vec<_>>()
            .join("\t");
        let (mut claims, unreadable) = atomos_test_world::claim::read(&line);
        match unreadable.first() {
            Some(error) => Err(error.to_string()),
            None => Ok(claims.remove(0)),
        }
    }

    /// The claim `id` of `kind` with `fields`, a test's: a line no claim
    /// is fails the test.
    pub(crate) fn claimed(id: &str, kind: &str, fields: &[&str]) -> Claim {
        read(id, kind, fields).unwrap_or_else(|why| panic!("{why}"))
    }

    /// A claim of each kind, by its word and its fields as the line format
    /// of docs/boot/testd.md writes them: what the daemon and its breaker
    /// are asked of.
    pub(crate) const SAMPLES: &[(&str, &[&str])] = &[
        ("file-equals", &["/etc/hostname", "gw"]),
        ("file-contains", &["/etc/hostname", "gw"]),
        ("memory-available", &["1073741824", "at-least"]),
        ("space-available", &["/var", "1073741824", "less-than"]),
        ("arc-limits", &["50"]),
        ("memory-share", &["/sys/block/zram0/disksize", "49", "51"]),
        ("capabilities", &["chrony.service", "0000000002000000"]),
        ("fully-named", &["host", "gw01", "office.example.com"]),
        (
            "sshd-reads",
            &["hostkey", "/run/a/key", "hostkeyagent", "/run/a/socket"],
        ),
        ("time-source-answers", &["gw.home.arpa"]),
        ("kea-serves-not", &["external"]),
        ("link-held", &["lan", "carrier", "global"]),
        (
            "routed",
            &["192.0.2.1", "-", "-", "-", "wan", "-", "-", "-"],
        ),
        ("sent-refused", &["wan", "192.0.2.1"]),
        ("path-is", &["/etc/hostname", "file"]),
        ("symlink-ends-with", &["/etc/localtime", "Europe/Berlin"]),
        ("command-contains", &["gw", "hostname"]),
        ("command-excludes", &["absent", "journalctl"]),
        ("command-succeeds", &["true"]),
        ("attack", &["workload", "true"]),
        ("command-refused", &["denied", "cat", "/etc/shadow"]),
        ("port-open", &["private", "tcp/22", "private"]),
        ("port-closed", &["uplink", "udp/123", "private"]),
        ("file-mode", &["/etc/shadow", "640"]),
        ("file-acl", &["/var/log/journal", "group:adm:r-x"]),
        ("mode-from-source", &["/etc/motd", "files/motd"]),
        ("file-owner", &["/etc/shadow", "root"]),
        ("file-group", &["/etc/shadow", "shadow"]),
        ("password-locked", &["root"]),
        (
            "tree-matches-source",
            &["/etc/skel", "files/skel", "dotfiles"],
        ),
        ("file-matches-source", &["/etc/motd", "files/motd"]),
        ("ntp-answers", &["127.0.0.1"]),
        ("nts-time", &["office", "time.example", "4460"]),
        ("routes", &["office", "uplink"]),
        ("forwards-port", &["uplink", "office", "tcp/443"]),
        ("echo-answered", &["private"]),
        ("echo-unanswered", &["uplink"]),
        ("echoed", &["office", "uplink"]),
        ("not-echoed", &["voice", "uplink"]),
        ("synproxied", &["uplink", "tcp/443", "7"]),
        ("window-scaled", &["uplink", "tcp/443", "7"]),
        ("unspoofed", &["uplink", "office", "tcp/443"]),
        ("bogon-refused", &["uplink", "tcp/443"]),
        ("xdp-verdicts", &[]),
        ("xdp-attached", &["office"]),
        ("xdp-judged", &["office", "10", "10"]),
        ("xdp-uncarried", &["office", "4094"]),
        ("xdp-served", &["office"]),
        (
            "dhcp-restarted",
            &[
                "office.10",
                "down",
                "up",
                "stop",
                "start",
                "office",
                "192.0.2.1",
                "stop-office",
                "start-office",
            ],
        ),
        ("xdp-late-port", &["office", "office", "guests"]),
        ("xdp-vlan-remade", &["office", "remake"]),
        ("bpf-unheld", &[]),
        (
            "hardware-seen",
            &["atomos-hardware.service", "/var/lib/atomos/hardware"],
        ),
        ("memory-peak", &["k3s.service", "1073741824"]),
        ("dhcp-flood-withstood", &["office", "made-up"]),
        ("dhcp-alone", &["voice", "office"]),
        (
            "reflected",
            &["mdns", "office", "guests", "udp/5353@192.0.2.7", "-"],
        ),
        ("reflected-under-flood", &["office", "guests", "tcp/631"]),
        ("answered-afar", &["uplink", "tcp/443"]),
        (
            "resolves",
            &[
                "office",
                "office",
                "gw.office.example",
                "192.0.2.1",
                "plain",
            ],
        ),
        (
            "resolves-not",
            &["guests", "office", "gw.office.example", "-", "dnssec"],
        ),
        (
            "http",
            &[
                "office",
                "office",
                "https://wiki.example.org/health",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
            ],
        ),
        (
            "http-not",
            &[
                "guests",
                "office",
                "https://wiki.example.org/",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
            ],
        ),
        (
            "http-node",
            &[
                "office",
                "office",
                "https://wiki.example.org/health",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
                "status",
                "up",
            ],
        ),
        (
            "http-node-not",
            &[
                "guests",
                "office",
                "https://wiki.example.org/health",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
                "status",
            ],
        ),
        ("tls", &["office", "office", "wiki.example", "443"]),
        ("tls-not", &["guests", "office", "wiki.example", "443"]),
        ("journal", &["k3s.service", "err", "-", "started"]),
        ("journal-not", &["k3s.service", "-", "-", "panic"]),
        ("clocked", &["office", "office"]),
        ("not-clocked", &["guests", "office"]),
        ("apart", &["office"]),
        (
            "name-held",
            &[
                "office",
                "gw.office.example",
                "02:00:00:00:00:02",
                "02:00:00:00:00:01",
            ],
        ),
        (
            "name-refused",
            &["office", "gw.office.example", "02:00:00:00:00:01"],
        ),
        ("leased", &["office", "any"]),
        ("not-leased", &["guests", "any"]),
        ("exposed", &["office", "office", "tcp/443"]),
        ("exposed-not", &["office", "office", "tcp/23,udp/69"]),
        ("encrypted", &["office", "office", "tcp/8443"]),
        ("encrypted-not", &["office", "office", "tcp/80"]),
        ("audited", &["office", "office", "ssh"]),
        ("audited-not", &["guests", "office", "ssh"]),
        ("ssh-audited", &["office", "office"]),
        ("ssh-identified", &["office", "office"]),
        (
            "tls-audited",
            &["office", "vault.example", "office", "4460", "nts", "strict"],
        ),
        ("latency", &["private", "private", "tcp/443", "5"]),
        ("latency-not", &["guests", "private", "tcp/443", "5"]),
        ("joined", &["uplink", "laptop"]),
        ("joined-out", &["uplink", "laptop"]),
        ("logs-in", &["office", "admin"]),
        ("greets", &["office", "admin", "Welcome\n"]),
        ("kept", &["example.org"]),
        ("answers-for", &["office", "192.0.2.9"]),
        ("answers-not-for", &["office", "192.0.2.9"]),
        ("reached-apart", &["office", "tcp/443"]),
        ("no-route", &["guests", "private"]),
        ("artefact", &["installer"]),
        ("timezone", &["Europe/Berlin"]),
        ("keymap", &["de"]),
        ("machine-id-kept", &[]),
        ("udf-read-only", &["/run"]),
        ("wires-encrypted", &["tcp/22=ssh;over-tls;-"]),
        ("no-private-keys", &["/usr"]),
        ("unbuilt", &["the installer", "file-mode", "/etc/x", "644"]),
        ("no-log-files", &["/var/log", "/var/log/journal"]),
        (
            "default-application",
            &["text/html", "org.atomos.Browser.desktop"],
        ),
        ("manual-page", &["/usr/share/doc/atomos/index.html"]),
        ("font-scripts", &["/usr/share/fonts"]),
        (
            "mount-option",
            &["/sys/fs/cgroup", "cgroup2", "favordynmods"],
        ),
        ("writes-declared", &["/etc/machine-id"]),
        ("sockets-attributed", &["wireguard/office", "51820"]),
        ("listeners-declared", &["office", "provider", "22,443"]),
        ("unit-active", &["greeter.service"]),
        ("unit-inactive", &["greeter.service"]),
        ("unit-steady", &["greeter.service"]),
        (
            "unit-listens",
            &["greeter.service", "tcp/8080", "http/8080"],
        ),
        ("pool-service-runs", &["data", "atomos-scrub-data.service"]),
        (
            "translated",
            &[
                "gtk40",
                "GTK 4.18.6",
                "de_DE.UTF-8",
                "-",
                "Cancel",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ],
        ),
        ("steps", &["check", "act"]),
        ("restart", &["k3s.service"]),
        ("disturb", &["network"]),
        ("upgrade", &["the machine"]),
        ("nothing-refused", &[]),
        ("kernel-setting", &["net.ipv4.ip_forward", "0"]),
        ("kernel-setting-not", &["net.ipv4.ip_forward", "1"]),
        ("answers-anew", &["wiki.office.example.com", "192.0.2.10"]),
        ("run-watched", &["unbound.service", "30000000"]),
        (
            "names-reloaded",
            &[
                "office",
                "atomos-reloaded.office.example.com",
                "02:00:00:00:4e:06",
            ],
        ),
        (
            "provoking",
            &[
                "seccomp",
                "errno",
                "socket",
                "file-equals",
                "/etc/hostname",
                "gw",
            ],
        ),
        ("devices-translated", &[]),
        ("profile-enforced", &["usr.sbin.unbound"]),
        ("neighbour-told", &["office", "office"]),
        ("neighbour-untold", &["office", "guests"]),
        ("wireguard-listens", &["wg0", "51820", "51821"]),
        ("wireguard-keyed", &["wg0"]),
        ("wireguard-peer", &["wg0", "-", "among", "10.0.0.0/24"]),
        ("isolation-leak-said", &["office", "192.0.2.1"]),
        ("proven", &["office", "tcp/22"]),
        ("mounts-held", &["/", "beneath", "-", "nosuid,nodev"]),
        ("nothing-raised", &["/home"]),
        (
            "pods-tasks",
            &["gw", "kubepods", "4", "8", "27", "13", "110", "573440"],
        ),
        ("resolved-here", &["example.com", "192.0.2.1"]),
        (
            "resolved-over-tls",
            &["192.0.2.53", "dns.example.com", "example.com", "192.0.2.1"],
        ),
        (
            "lease-aside",
            &["lab", "uplink", "192.0.2.1", "-", "-", "-"],
        ),
        (
            "once-started",
            &["chrony.service", "60", "file-equals", "/etc/hostname", "gw"],
        ),
    ];

    /// The sample claim of `kind`.
    pub(crate) fn sample(kind: &str) -> Check {
        let (_, fields) = SAMPLES
            .iter()
            .find(|(word, _)| *word == kind)
            .unwrap_or_else(|| panic!("no sample of a {kind} claim"));
        claimed("a:b", kind, fields).check
    }

    /// A round over `claims`, each answered by `answers` from its id and how
    /// often it was asked before, on a clock that only the round's pauses
    /// and `answers` move: which held, how many failed, the ids in the
    /// order they were asked, and how long the round took on that clock.
    /// Told failing what `failing` names, and asking the attack round where
    /// `attacking`.
    fn round_of(
        claims: &str,
        (failing, attacking): (&str, bool),
        answers: impl Fn(&str, usize, &Moved) -> Answer,
    ) -> (Vec<bool>, usize, Vec<String>, std::time::Duration) {
        let (claims, unreadable) = claim::read(claims);
        let clock = Moved::new();
        let started = clock.now();
        let asked = RefCell::new(Vec::<String>::new());
        let ask = |claim: &claim::Claim, _: &Asking| {
            let before = asked.borrow().iter().filter(|id| **id == claim.id).count();
            asked.borrow_mut().push(claim.id.clone());
            answers(&claim.id, before, &clock)
        };
        let (held, failed) = super::round(
            &claims,
            (&unreadable, failing, attacking),
            (&clock, &own_hardware()),
            ask,
            as_it_is,
            None,
            &|_: &str| {},
        );
        (held, failed, asked.into_inner(), clock.now() - started)
    }

    /// Verifies: REQ-NET-872, REQ-NET-875 (the study leasewayout's breakers,
    /// asked on the line): `unrule` of R0 and of the range's rule,
    /// `unroute`, `rule`, `up-first` and `lookup`, each taken by the line, NetworkManager asked
    /// through a stand-in for `nmcli` that keeps what it is asked and says
    /// a profile's rules as NetworkManager says them. Technique: partition
    /// of the five commands, a lookup sent and one arriving on a link.
    /// Oracle: the stand-in's own record of each ask, in order -- the rules
    /// read, then written back without the one taken away; the
    /// profile's own routes set to none on its device; the profile
    /// brought up; the network's profile down and up, after the way out's
    /// down where the test's network has one -- and the line each command
    /// is answered by, as the transcript's judge reads it back.
    #[test]
    fn the_line_takes_a_network_aside_s_rules_away_and_brings_its_profile_up() {
        let (transcript, said) = crate::transcript::Transcript::kept();
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (nmcli, log) = (directory.path().join("nmcli"), directory.path().join("log"));
        let (main, private, range) = (
            "priority 32500 from 0.0.0.0/0 suppress_prefixlength 0 table 254",
            "priority 32501 to 10.0.0.0/8 suppress_prefixlength 7 table 2000",
            "priority 32505 to 198.19.2.0/24 suppress_prefixlength 23 table 2000",
        );
        atomos_testkit::executable::write(
            &nmcli,
            format!(
                "#!/bin/sh\necho \"$*\" >> {log}\n[ \"$1\" != -g ] || echo '{main}, {private}, \
                 {range}'\n",
                log = log.display()
            ),
            0o755,
        );
        let unasked = |_: &str| -> Result<(), String> {
            panic!("no step restarts a unit here");
        };
        let mut line = super::Line {
            rounds: 1,
            claims: &[],
            rounded: &[],
            held: &[],
            failing: "",
            breaking: "",
            one_by_one: crate::breaking::OneByOne::new("", crate::systemd::MACHINE),
            stepping: crate::asked::Stepping::default(),
            journal: "/nonexistent/journalctl",
            restart: &unasked,
            reboot: &["/nonexistent/systemctl", "reboot"],
            nmcli: nmcli.to_str().expect("a path in UTF-8"),
            alone: &NOWHERE_ALONE,
            transcript: &transcript,
        };
        for command in [
            crate::asked::Command::Unrule("storage".to_owned(), crate::routes::Unruled::Main),
            crate::asked::Command::Unrule("storage".to_owned(), crate::routes::Unruled::Range),
            crate::asked::Command::Unroute("storage".to_owned()),
            crate::asked::Command::Rule("storage".to_owned()),
            crate::asked::Command::UpFirst("storage".to_owned()),
            crate::asked::Command::Lookup(std::net::Ipv4Addr::new(127, 0, 0, 2).into(), None),
            crate::asked::Command::Lookup(
                std::net::Ipv4Addr::new(127, 0, 0, 2).into(),
                Some(("lo".to_owned(), None)),
            ),
        ] {
            super::on_the_line(command, &mut line);
        }
        let asked = std::fs::read_to_string(&log).expect("the stand-in ran");
        let read = "-g ipv4.routing-rules connection show storage";
        assert!(
            asked.starts_with(&format!(
                "{read}\ndevice modify storage ipv4.routing-rules {private}, {range}\n{read}\n\
                 device modify storage ipv4.routing-rules {main}, {private}\ndevice modify \
                 storage ipv4.routes \nconnection up storage\n"
            )),
            "{asked}"
        );
        assert!(
            asked.contains("connection down storage\nconnection up storage\n"),
            "{asked}"
        );
        assert_eq!(line.rounds, 1, "no round was asked");
        // Each answered by its own word: the five by what was done, each
        // lookup by what was asked -- the destination, and the link it
        // arrives on -- and the route found, or why none was.
        let said = said();
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 7, "{said}");
        assert_eq!(
            lines[..5],
            [
                "TESTD unruled storage r0",
                "TESTD unruled storage range",
                "TESTD unrouted storage",
                "TESTD ruled storage",
                "TESTD upped-first storage",
            ],
            "{said}"
        );
        let looked = |line: &str, asked: &str| {
            line.strip_prefix("TESTD looked-up ")
                .and_then(|rest| rest.strip_prefix(asked))
                .is_some_and(|rest| rest.starts_with([' ', '\t']))
        };
        assert!(looked(lines[5], "127.0.0.2"), "{said}");
        assert!(!lines[5].contains(" from "), "{said}");
        assert!(
            lines[6].starts_with("TESTD looked-up 127.0.0.2 from "),
            "{said}"
        );
        assert!(lines[6].contains(" on lo"), "{said}");
    }

    /// A machine of its own hardware, whose answers say nothing of a host.
    fn own_hardware() -> crate::taken::Watch {
        crate::taken::Watch::own_hardware()
    }

    /// Verifies: REQ-TEST-894. Technique: state-transition -- a unit run,
    /// then its kept run asked again while the machine settles. Oracle: the
    /// specification (docs/boot/testd.md, "What the host took"): the failure
    /// is said with the time its run took, never a re-ask's moment.
    #[test]
    fn a_failure_answered_by_its_kept_run_is_said_with_that_run_s_time() {
        let (claims, _) =
            claim::read("storage:scrubs\t3\tstorage:-\tpool-service-runs\tdata\ta.service\n");
        let clock = Moved::new();
        let ask = |_: &claim::Claim, asking: &Asking| {
            if let Some((answer, _)) = asking.ran("a.service") {
                return answer;
            }
            clock.advance(DAEMON_PAUSE);
            let answer = Answer::Failed("a.service did not end well".to_owned());
            asking.keep("a.service", answer.clone(), 0);
            answer
        };
        let said = RefCell::new(Vec::<String>::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let _ = super::round(
            &claims,
            (&[], "", false),
            (&clock, &own_hardware()),
            ask,
            as_it_is,
            None,
            &say,
        );
        let took: Vec<Option<u64>> = said
            .into_inner()
            .iter()
            .filter_map(|line| atomos_test_answer::Answer::read(line))
            .map(|answer| answer.took)
            .collect();
        assert_eq!(took, [u64::try_from(DAEMON_PAUSE.as_millis()).ok()]);
    }

    /// Verifies: REQ-TEST-894. Technique: partition by verdict, on a
    /// virtual machine whose kernel's files are the test's own: its
    /// firmware QEMU's. Oracle: the specification (docs/boot/testd.md, "What
    /// it says"): a failed answer says first what the host took, as its
    /// values too; one that held says nothing of it.
    #[test]
    fn a_round_on_a_virtual_machine_says_first_what_its_host_took_of_each_failure() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let dmi = root.path().join("sys/class/dmi/id");
        std::fs::create_dir_all(&dmi).expect("made");
        std::fs::write(dmi.join("sys_vendor"), "QEMU\n").expect("written");
        std::fs::create_dir_all(root.path().join("proc")).expect("made");
        std::fs::write(
            root.path().join("proc/stat"),
            "cpu  5 0 0 5 0 0 0 7 0 0\ncpu0 5 0 0 5 0 0 0 7 0 0\n",
        )
        .expect("written");
        let watch = crate::taken::Watch::under(root.path(), false);
        let (claims, unreadable) = claim::read(
            "a:held\t1\ta:-\tpath-is\t/\tdirectory\nb:failed\t1\tb:-\tpath-is\t/\tdirectory\n",
        );
        let said = RefCell::new(Vec::<String>::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let _ = super::round(
            &claims,
            (&unreadable, "", false),
            (&Moved::new(), &watch),
            |claim: &claim::Claim, _: &Asking| match claim.id.as_str() {
                "a:held" => Answer::Ok(crate::answer::content("")),
                _ => Answer::Failed("why".to_owned()),
            },
            as_it_is,
            None,
            &say,
        );
        let lines: Vec<atomos_test_answer::Answer> = said
            .into_inner()
            .iter()
            .filter_map(|line| atomos_test_answer::Answer::read(line))
            .collect();
        let [held, failed] = lines.as_slice() else {
            panic!("two answers: {lines:?}");
        };
        assert_eq!((held.reason.as_str(), held.taken), ("", None));
        let taken = failed.taken.expect("what the host took");
        assert_eq!(taken.steal, 0, "no steal grew");
        assert_eq!(failed.reason, taken.before("why"));
    }

    /// Verifies: REQ-BOOT-211. Technique: partition. Oracle: specification.
    #[test]
    fn a_claim_not_judged_is_counted_with_what_failed_and_asked_once() {
        // One claim held, one not judged: the round is not passed, and the
        // unjudged one -- whose proof the machine does not hold to be asked
        // again for -- is asked once, as a failure told failing is.
        let claims = "system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n\
                      networks:up/private\t3\tnetworks:1\txdp-attached\tprivate\n";
        let (held, failed, asked, _) = round_of(claims, ("", false), |id, _, _| match id {
            "networks:up/private" => Answer::Unjudged("not made: before it".to_owned()),
            _ => Answer::Ok(crate::answer::value("synchronised")),
        });
        assert_eq!(held, [true, false]);
        assert_eq!(failed, 1);
        assert_eq!(asked, ["system:hostname", "networks:up/private"]);
    }

    /// Verifies: REQ-CI-802. Technique: fault-injection. Oracle: specification.
    #[test]
    fn the_machine_under_test_s_round_says_what_coming_up_took_and_answers_as_ever() {
        // Technique: fault injection, a machine whose kernel's files are
        // missing, so that its readings are said as `nothing` with why.
        // Oracle: docs/boot/testd.md -- the readings said just before the
        // summary, and the round's answers what they are without them.
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let measuring = crate::measured::Measuring::started(crate::measured::Places {
            processes: root.path().join("proc"),
            groups: root.path().join("cgroup"),
        });
        let (claims, unreadable) = claim::read("checks:it\t1\tchecks:-\tpath-is\t/\tdirectory\n");
        let said = RefCell::new(Vec::<String>::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let clock = Moved::new();
        let (held, failed) = super::round(
            &claims,
            (&unreadable, "", false),
            (&clock, &own_hardware()),
            |_: &claim::Claim, _: &Asking| Answer::Ok(crate::answer::content("")),
            as_it_is,
            Some(&measuring),
            &say,
        );
        assert_eq!((held, failed), (vec![true], 0));
        let said = said.into_inner();
        assert_eq!(said.len(), 3, "{said:?}");
        assert!(said[0].starts_with("TESTD ok checks:it"), "{said:?}");
        assert!(
            said[1].starts_with("TESTD measured nothing\t") && said[1].contains("proc/stat"),
            "the readings just before the summary: {said:?}"
        );
        assert_eq!(
            said[2], "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged",
            "{said:?}"
        );
    }

    #[test]
    fn a_live_claim_failing_in_a_first_pass_longer_than_settling_is_asked_again_and_holds() {
        // Finding L: on an emulated processor the first pass outlasts the
        // whole window. The clock arriving claim fails on its first ask, and
        // the walk of the filesystem after it takes longer than the machine
        // is given; the window counts from the end of the pass, so the clock
        // is asked again and holds.
        let claims = "time:synchronised\t4\ttime:-\tcommand-succeeds\tchronyc\n\
                      hardening:no_private_keys\t2\thardening:-\tpath-is\t/\tanything\n";
        let (held, failed, asked, _) =
            round_of(claims, ("", false), |id, before, clock| match id {
                "time:synchronised" if before == 0 => Answer::Failed("states , reach ,".to_owned()),
                "hardening:no_private_keys" => {
                    // The long run's took about 107 s, nearly twice the window.
                    clock.advance(SETTLING * 2);
                    Answer::Ok(crate::answer::value(
                        "no file under / looks like a private key",
                    ))
                }
                _ => Answer::Ok(crate::answer::value("synchronised")),
            });
        assert_eq!(held, [true, true]);
        assert_eq!(failed, 0);
        assert_eq!(
            asked,
            [
                "time:synchronised",
                "hardening:no_private_keys",
                "time:synchronised"
            ]
        );
    }

    #[test]
    fn a_failing_claim_is_asked_again_only_where_it_is_live_and_not_told_failing() {
        // A file's claim, one the test says fails where it runs, and an
        // operator's test are each asked once; the live claim that never
        // holds is asked once a pause for the whole window, and said as it
        // last answered. The operator's test is asked last.
        let claims = "networks:up/private\t3\tnetworks:1\txdp-attached\tprivate\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n\
                      system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n\
                      dns:reaches/9.9.9.9\t4\tdns:-\tresolves\tlan\tlan\t9.9.9.9\t-\tplain\n\
                      broken\n";
        let (held, failed, asked, took) = round_of(claims, ("dns:", false), |id, before, _| {
            Answer::Failed(format!("{id} no, {before}"))
        });
        assert_eq!(held, [false; 4]);
        // Four claims, and the line that is none.
        assert_eq!(failed, 5);
        let again =
            usize::try_from(SETTLING.as_secs() / DAEMON_PAUSE.as_secs()).unwrap_or(usize::MAX);
        let mut expected = vec![
            "networks:up/private",
            "system:hostname",
            "dns:reaches/9.9.9.9",
        ];
        expected.extend(std::iter::repeat_n("networks:up/private", again));
        expected.push("tests:reach");
        assert_eq!(asked, expected);
        assert_eq!(took, SETTLING);
    }

    #[test]
    fn the_attacks_are_a_round_of_their_own_asked_only_where_the_start_asks_it() {
        // Decision 0152, amended 2026-12-25: the attacks took 17 to 50 s of
        // every test machine's start, and its memory and its workload, which
        // the claims and tests beside it met. Asked, the attacks come after
        // every other claim, the operator's tests among them, each once --
        // one that fails is no claim of the machine's settling, and is not
        // made again. Not asked, none is made, and each is said to be the
        // round's: neither held nor failed.
        let claims = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\tworkload\ttrue\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n\
                      system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n";
        let (held, failed, asked, took) = round_of(claims, ("", true), |id, _, _| {
            if id == "exhaustion:fork_bomb" {
                Answer::Failed("the base stalled".to_owned())
            } else {
                Answer::Ok(crate::answer::content(""))
            }
        });
        assert_eq!(held, [false, true, true]);
        assert_eq!(failed, 1);
        assert_eq!(
            asked,
            ["system:hostname", "tests:reach", "exhaustion:fork_bomb"]
        );
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
        let (held, failed, asked, _) = round_of(claims, ("", false), |_, _, _| {
            Answer::Ok(crate::answer::content(""))
        });
        assert_eq!(held, [false, true, true]);
        assert_eq!(failed, 0);
        assert_eq!(asked, ["system:hostname", "tests:reach"]);
    }

    /// Requirement decision 0277 §3 with the coordinator's ruling of
    /// 2026-12-26 (a step's world held to the main world's record): a start
    /// handed `atomos.unasked` asks nothing -- not a claim, not an attack,
    /// not a pause -- and says the summary of a round of nothing, whose end
    /// the run waits for as for any round's; one not handed it asks its
    /// round as ever. Technique: partition of the start. Oracle: the
    /// summary's form (docs/boot/testd.md, "What it says").
    #[test]
    fn a_start_that_asks_no_round_asks_nothing_and_says_so_and_another_asks_its_round() {
        let claims = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\tworkload\ttrue\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n\
                      system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n";
        let (claims, unreadable) = claim::read(claims);
        let started = |unasked| {
            let clock = Moved::new();
            let begun = clock.now();
            let asked = RefCell::new(Vec::<String>::new());
            let ask = |claim: &claim::Claim, _: &Asking| {
                asked.borrow_mut().push(claim.id.clone());
                Answer::Ok(crate::answer::content(""))
            };
            let said = RefCell::new(Vec::<String>::new());
            let say = |line: &str| said.borrow_mut().push(line.to_owned());
            let (held, failed) = super::first_round(
                &claims,
                (&unreadable, "", true, unasked),
                (&clock, &own_hardware()),
                ask,
                as_it_is,
                None,
                &say,
            );
            let took = clock.now() - begun;
            (held, failed, asked.into_inner(), said.into_inner(), took)
        };
        let (held, failed, asked, said, took) = started(true);
        assert_eq!(held, [false; 3], "none held: none was asked");
        assert_eq!(failed, 0);
        assert!(asked.is_empty(), "{asked:?}");
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
        assert_eq!(
            said,
            ["TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged"]
        );
        let (held, failed, asked, said, _) = started(false);
        assert_eq!(held, [true; 3]);
        assert_eq!(failed, 0);
        assert_eq!(
            said.last().map(String::as_str),
            Some("TESTD summary 3 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged"),
            "{said:?}"
        );
        assert_eq!(
            asked,
            ["system:hostname", "tests:reach", "exhaustion:fork_bomb"]
        );
    }

    #[test]
    fn a_live_claim_about_unbuilt_work_is_said_at_once_and_never_waited_for() {
        // PF-1: a claim declared unbuilt -- then journal sealing, now a
        // backup where the vault does not open at boot -- held every round
        // the whole minute, for an answer that could only move from
        // `unbuilt` to `ok`. Asked once, and the round over with its first
        // pass.
        let claims = "backup:endpoint\t3\tbackup:-\tunbuilt\tnot built\txdp-attached\tx\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n";
        let (held, failed, asked, took) = round_of(claims, ("", false), |id, _, _| {
            if id == "backup:endpoint" {
                Answer::Unbuilt("not built".to_owned())
            } else {
                Answer::Ok(crate::answer::value("true"))
            }
        });
        assert_eq!(held, [false, true]);
        assert_eq!(failed, 0);
        assert_eq!(asked, ["backup:endpoint", "tests:reach"]);
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
    }

    #[test]
    fn a_failing_then_holding_claim_still_settles_beside_one_about_unbuilt_work() {
        // The window is kept open for the claim that fails while the
        // machine arrives -- what settling exists for -- and the claim about
        // unbuilt work is asked once more as it ends, holding by then.
        let claims = "networks:up/private\t3\tnetworks:1\txdp-attached\tprivate\n\
                      backup:endpoint\t3\tbackup:-\tunbuilt\tnot built\txdp-attached\tx\n";
        let (held, failed, asked, took) =
            round_of(claims, ("", false), |id, before, _| match (id, before) {
                ("networks:up/private", 0..=4) => Answer::Failed("no carrier".to_owned()),
                ("backup:endpoint", 0) => Answer::Unbuilt("not built".to_owned()),
                _ => Answer::Ok(crate::answer::value("up")),
            });
        assert_eq!(held, [true, true]);
        assert_eq!(failed, 0);
        let mut expected = vec!["networks:up/private", "backup:endpoint"];
        expected.extend(std::iter::repeat_n("networks:up/private", 5));
        expected.push("backup:endpoint");
        assert_eq!(asked, expected);
        // Five pauses: the window ended when the link came up.
        assert_eq!(took, DAEMON_PAUSE * 5);
    }

    /// Verifies: REQ-TEST-860. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_round_asks_in_one_asking_so_a_unit_runs_once_while_the_machine_settles() {
        // M19.47: the round asks a failing live claim again at each pause;
        // a claim that runs a unit is answered by its one run in the round
        // -- never started at each ask, which met systemd's start limit --
        // and the next round is an asking of its own and runs it again.
        let (claims, _) =
            claim::read("storage:scrubs\t3\tstorage:-\tpool-service-runs\tdata\ta.service\n");
        let clock = Moved::new();
        let (asks, runs) = (std::cell::Cell::new(0usize), std::cell::Cell::new(0usize));
        let ask = |_: &claim::Claim, asking: &Asking| {
            asks.set(asks.get() + 1);
            if let Some((answer, _)) = asking.ran("a.service") {
                return answer;
            }
            runs.set(runs.get() + 1);
            let answer = Answer::Failed("a.service did not end well".to_owned());
            asking.keep("a.service", answer.clone(), 0);
            answer
        };
        let (held, failed) = super::round(
            &claims,
            (&[], "", false),
            (&clock, &own_hardware()),
            ask,
            as_it_is,
            None,
            &|_: &str| {},
        );
        assert_eq!((held, failed), (vec![false], 1));
        let again =
            usize::try_from(SETTLING.as_secs() / DAEMON_PAUSE.as_secs()).unwrap_or(usize::MAX);
        assert_eq!((asks.get(), runs.get()), (1 + again, 1));
        let _ = super::round(
            &claims,
            (&[], "", false),
            (&clock, &own_hardware()),
            ask,
            as_it_is,
            None,
            &|_: &str| {},
        );
        assert_eq!((asks.get(), runs.get()), ((1 + again) * 2, 2));
    }

    #[test]
    fn one_claim_is_asked_once_by_its_id_and_none_that_is_not_there() {
        let (claims, _) =
            claim::read("links:carries/ber-ham\t4\tlinks.between:3\tpath-is\t/\tdirectory\n");
        // Said on the daemon's line: that it holds, and that the other is
        // none of the machine's.
        let transcript = crate::transcript::Transcript::default();
        super::asked_once(&claims, "links:carries/ber-ham", None, &transcript);
        super::asked_once(&claims, "links:carries/ber-muc", None, &transcript);
        assert_eq!(claims.len(), 1);
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command told what
    /// it needs but unable to do it: a DHCP server on a card there is none
    /// of, a time asked where no request may be sent (the broadcast
    /// address, refused a socket that did not ask for it), a provider whose
    /// terms are not there; and a listener told no ports, which listens on
    /// nothing and is done. Oracle: specification (each command's exit
    /// status, 1 for what could not be done).
    #[test]
    fn a_command_told_what_it_needs_and_unable_to_do_it_fails() {
        for words in [
            &[
                "serve-dhcp",
                "atomos-none0",
                "10.0.0.1",
                "10.0.0.2",
                "24",
                "/nonexistent/taken",
            ][..],
            // Its routes read, or refused before it binds: a carrier and its
            // routes on a card there is none of, and a route that is none.
            &[
                "serve-dhcp",
                "atomos-none0",
                "10.0.0.1",
                "10.0.0.2",
                "24",
                "/nonexistent/taken",
                "classless",
                "10.0.0.0/25",
            ],
            &[
                "serve-dhcp",
                "atomos-none0",
                "10.0.0.1",
                "10.0.0.2",
                "24",
                "/nonexistent/taken",
                "classless",
                "10.0.0.1/24",
            ],
            // How long a lease lasts first, with routes and without.
            &[
                "serve-dhcp",
                "atomos-none0",
                "10.0.0.1",
                "10.0.0.2",
                "24",
                "/nonexistent/taken",
                "20",
                "classless",
                "10.0.0.0/25",
            ],
            &[
                "serve-dhcp",
                "atomos-none0",
                "10.0.0.1",
                "10.0.0.2",
                "24",
                "/nonexistent/taken",
                "20",
            ],
            &["ask-time", "255.255.255.255"],
            &["serve-update", "127.0.0.1:0", "/nonexistent/provider"],
            &["serve-provider", "127.0.0.1:0", "/nonexistent/provider"],
            &["serve-page", "127.0.0.1:0", "/nonexistent/pages"],
        ] {
            assert_eq!(
                ran(words),
                exit(std::process::ExitCode::FAILURE),
                "{words:?}"
            );
        }
        assert_eq!(
            ran(&["listen", "127.0.0.1"]),
            exit(std::process::ExitCode::SUCCESS)
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command whose
    /// words its own reader reads, called without what it needs. Oracle:
    /// specification (each says how it is called and fails with 1).
    #[test]
    fn a_command_reading_its_own_words_fails_without_what_it_needs() {
        for words in [
            &["io-uring"][..],
            &["mapping"],
            &["opened-beneath"],
            &["confinement-within"],
            &["set-kernel-setting"],
            &["draft-writes"],
            &["vxlan"],
            &["unlink"],
            &["manager-reached"],
            &["manager-out-of-reach", "x"],
            &["ask-from-vlan"],
            &["trace-rest"],
            &["hold-accessibility-bus"],
            &["weighed"],
            &["write-xor-execute"],
            &["grant-device"],
            &["view-local-zone"],
            &["view-local-data"],
            &["view-local-zone-remove"],
            &["flush-infra"],
            &["read-credentials"],
            // And one that takes nothing, given something.
            &["list-auth-zones", "all"],
            &["hold-key"],
            &["hold-key", "capslock"],
        ] {
            assert_eq!(
                ran(words),
                exit(std::process::ExitCode::FAILURE),
                "{words:?}"
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the world's resolver
    /// with a zone that is not there, and with a certificate and key that
    /// are not there. Oracle: specification (`serve-dns` fails where what
    /// it is to answer from cannot be read).
    #[test]
    fn the_world_s_resolver_fails_where_its_zone_or_certificate_cannot_be_read() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-serve-dns-")
            .tempdir()
            .expect("a directory of the test's own");
        let zone = temporary.path().join("zone");
        std::fs::write(&zone, ". 6 3600 00\n").expect("written");
        let zone = zone.to_string_lossy().into_owned();
        for words in [
            &["serve-dns", "192.0.2.1", "/nonexistent/zone"][..],
            &[
                "serve-dns",
                "--certificate=/nonexistent/c.pem",
                "--key=/nonexistent/k.pem",
                "192.0.2.1",
                &zone,
            ],
        ] {
            assert_eq!(
                ran(words),
                exit(std::process::ExitCode::FAILURE),
                "{words:?}"
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of no
    /// command, which only a hand-made invocation is, one whose operand is
    /// not the type the tree reads it as, and one missing an operand.
    /// Oracle: specification (the tree's usage status).
    #[test]
    fn an_invocation_its_tree_never_gives_ends_with_the_usage_status() {
        let none = Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(
            exit(super::run(&none)),
            exit(std::process::ExitCode::from(2))
        );
        let unread = Invocation {
            path: vec![COMMAND_LINE.root, &atomos_testd::command_line::ASK_TIME],
            given: Vec::new(),
            operands: vec!["ten".into()],
            assigned: vec![0],
        };
        assert_eq!(
            exit(super::run(&unread)),
            exit(std::process::ExitCode::from(2))
        );
        let missing = Invocation {
            path: vec![COMMAND_LINE.root, &atomos_testd::command_line::ATTACH_PPP],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(
            exit(super::run(&missing)),
            exit(std::process::ExitCode::from(2))
        );
        // A card and no scanner, which the tree's one-at-least never gives:
        // refused before the card is touched.
        let unnamed = Invocation {
            path: vec![
                COMMAND_LINE.root,
                &atomos_testd::command_line::SERVE_SCANNERS,
            ],
            given: Vec::new(),
            operands: vec!["scan0".into()],
            assigned: vec![0],
        };
        assert_eq!(
            exit(super::run(&unnamed)),
            exit(std::process::ExitCode::from(2))
        );
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- one word and three.
    /// Oracle: specification (the first apart from the rest).
    #[test]
    fn the_words_of_an_operand_of_one_at_least_are_the_first_and_the_rest() {
        let named = |scanners: &[&str]| Invocation {
            path: vec![
                COMMAND_LINE.root,
                &atomos_testd::command_line::SERVE_SCANNERS,
            ],
            given: Vec::new(),
            operands: std::iter::once("scan0")
                .chain(scanners.iter().copied())
                .map(Into::into)
                .collect(),
            assigned: std::iter::once(0)
                .chain(scanners.iter().map(|_| 1))
                .collect(),
        };
        assert_eq!(
            super::some::<String>(&named(&["a"]), 1).ok(),
            Some(("a".to_owned(), Vec::new()))
        );
        assert_eq!(
            super::some::<String>(&named(&["a", "b", "c"]), 1).ok(),
            Some(("a".to_owned(), vec!["b".to_owned(), "c".to_owned()]))
        );
    }

    #[test]
    fn what_came_of_a_break_is_said_with_its_outcome_or_why_nothing_was() {
        // Technique: partition -- broken, each outcome, and not broken.
        // Oracle: the daemon's line, docs/boot/testd.md ("Asked on its
        // line").
        assert_eq!(super::said("mended", "dns:x", Ok(())), "TESTD mended dns:x");
        assert_eq!(
            super::said("mended", "dns:x", Err("no such claim".to_owned())),
            "TESTD mended dns:x\tno such claim"
        );
        for (outcome, line) in [
            (answer::Outcome::Otherwise, "TESTD broke dns:x otherwise"),
            (answer::Outcome::Refused, "TESTD broke dns:x refused"),
            (answer::Outcome::Silent, "TESTD broke dns:x silent"),
            (answer::Outcome::Stopped, "TESTD broke dns:x stopped"),
        ] {
            assert_eq!(super::said_broken("dns:x", Ok((outcome, false))), line);
            assert_eq!(
                super::said_broken("dns:x", Ok((outcome, true))),
                format!("{line} another")
            );
        }
        assert_eq!(
            super::said_broken("dns:x", Err("no such claim".to_owned())),
            "TESTD broke dns:x\tno such claim"
        );
        // And answered so on the daemon's line, its standard output.
        super::reply(
            "mended",
            "dns:x",
            Ok(()),
            &crate::transcript::Transcript::default(),
        );
    }

    #[test]
    fn a_command_the_prober_runs_exits_as_it_ended() {
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        assert_eq!(
            exit(super::exited("serve-page", Ok(()))),
            exit(std::process::ExitCode::SUCCESS)
        );
        assert_eq!(
            exit(super::exited("serve-page", Err("no pages".to_owned()))),
            exit(std::process::ExitCode::FAILURE)
        );
    }

    #[test]
    fn a_readout_on_the_line_says_the_table_the_network_or_each_part_s_memory() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(directory.path().join("nf_conntrack_count"), "3\n").expect("written");
        std::fs::write(directory.path().join("nf_conntrack_max"), "131072\n").expect("written");
        std::fs::write(directory.path().join("meminfo"), "MemTotal: 2 kB\n").expect("written");
        std::fs::write(
            directory.path().join("slabinfo"),
            "slabinfo - version: 2.1\n# name\n",
        )
        .expect("written");
        let at = |name: &str| directory.path().join(name).to_string_lossy().into_owned();
        let (netfilter, meminfo, absent) = (at(""), at("meminfo"), at("no-zfs"));
        let slabinfo = at("slabinfo");
        let machine = crate::memory::Machine {
            showing: &["printf", "Id=atomos-time.service\nMemoryPeak=4\n"],
            arcstats: &absent,
            meminfo: &meminfo,
            slabinfo: &slabinfo,
            root: &absent,
            groups: &absent,
        };
        let network = crate::network_state::Network {
            netfilter: &netfilter,
            net: &netfilter,
            ruleset: &["printf", "table inet atomos {\n}\n"],
            neighbours: &["printf", ""],
        };
        let read_out = |readout| super::read_out(readout, (&network, &machine));
        assert_eq!(
            read_out(crate::asked::ReadOut::Tracked),
            "TESTD tracked 3 131072\tsynproxy=unread TcpExt=unread listen=unread"
        );
        assert_eq!(
            read_out(crate::asked::ReadOut::Network),
            "TESTD network tracked 3 131072\nTESTD network ruleset\ttable inet atomos {\n\
             TESTD network ruleset\t}\nTESTD network done"
        );
        // A root that says no memory blocks: said, and the rest read.
        let memory = read_out(crate::asked::ReadOut::Memory);
        assert!(
            memory.starts_with(&format!(
                "TESTD memory failed\t{absent}/sys/devices/system/memory"
            )),
            "{memory}"
        );
        assert!(
            memory.ends_with(
                "\nTESTD memory unit atomos-time.service 4\nTESTD memory meminfo MemTotal 2048\n\
                 TESTD memory done"
            ),
            "{memory}"
        );
    }

    /// Requirement: what an accept loop of the prober's says is the
    /// message the loop names (decision 0256). Technique: example. Oracle:
    /// the journal handed, which records the message.
    #[test]
    fn an_accept_loop_s_line_is_said_as_the_message_it_names() {
        let mut recording = atomos_journal::Recording::default();
        let mut said = super::said_accepting(&mut recording);
        said(Priority::Warning, &CONNECTION_NOT_ACCEPTED, "not accepted");
        drop(said);
        assert_eq!(recording.said(), [CONNECTION_NOT_ACCEPTED.id]);
    }
}
