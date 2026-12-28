// SPDX-License-Identifier: Apache-2.0

//! The daemon's run: the command its tree read ([`atomos_testd::command_line`])
//! run with the values the tree read -- `verify`, the claims answered and
//! the daemon's line served, or one of the commands it is run again as.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{FromArgument, Invocation, USAGE, Unreadable};
use atomos_test_world::answer::THE_ATTACK_ROUND;
use atomos_testd::command_line::{self, Hexadecimal, Parsed};

use crate::settling::Monotonic;
use crate::{
    answer, asked, attacks, breaking, claim, confinement, dhcp, dns, evidence, fill, fixtures,
    full, horizon, ingress, journal, memory, nts, page, probe, provider, radios, read_cost,
    scanners, service_manager, settling, signer, ssh, systemd, threads, tls, tracked, way,
};

/// Where the build puts the claims.
const CLAIMS: &str = "/usr/lib/atomos/expectations";

/// The claims a run leaves out (Q-187), a claim's id a line: the system
/// credential `atomos test` hands the machine through its firmware, which
/// systemd keeps here.
const LEFT_OUT: &str = "/run/credentials/@system/atomos.left-out";

/// The claims the breaking run answers and does not break, an id a line
/// (measurement 0073).
const UNBROKEN: &str = "/run/credentials/@system/atomos.unbroken";

/// The claims a test knows fail where it boots the machine -- a world it
/// does not stand for, a partner it boots later -- each an id, or the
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

/// How long `systemctl reboot` is given to hand the reboot to systemd, which
/// is all it does before it returns.
const REBOOTING: std::time::Duration = std::time::Duration::from_secs(30);

/// Where this machine is read out: its connection table, and what each of
/// its parts held at most.
const READ_FROM: (&str, &memory::Machine<'static>) = (tracked::NETFILTER, &memory::MACHINE);

/// The command `invocation` names, run: how it ended. An invocation its
/// tree would never give -- no command, or a value of a type the tree does
/// not read it as -- ends with the usage status, said why on standard
/// error.
#[expect(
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
    for part in [served, asked, probed] {
        if let Some(ended) = part(&path, invocation)? {
            return Ok(ended);
        }
    }
    Err(Unreadable::because("no command of the tree's"))
}

/// [`ran`]'s command where it is the daemon itself or one of the world's
/// servers and devices the daemon stands up: none where it is another.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn served(path: &[&str], invocation: &Invocation) -> Result<Option<ExitCode>, Unreadable> {
    Ok(Some(match path {
        ["verify"] => {
            verify(&optional::<PathBuf>(invocation, 0)?.unwrap_or_else(|| PathBuf::from(CLAIMS)))
        }
        ["serve-dhcp"] => {
            let offer = dhcp::Offer {
                own: address(invocation, 1)?,
                address: address(invocation, 2)?,
                prefix: one(invocation, 3)?,
            };
            exited(
                "serve-dhcp",
                dhcp::serve(
                    &one::<String>(invocation, 0)?,
                    offer,
                    &one::<PathBuf>(invocation, 4)?,
                ),
            )
        }
        ["listen"] => exited(
            "listen",
            probe::crossing::listen(address(invocation, 0)?, &invocation.operand(1)?),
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
            provider::serve_request(
                &one::<PathBuf>(invocation, 0)?,
                invocation.flag(&command_line::PROVIDER_ADDRESS),
                std::io::stdin(),
                std::io::stdout(),
            ),
        ),
        ["serve-page"] => exited(
            "serve-page",
            page::serve_request(
                &one::<PathBuf>(invocation, 0)?,
                std::io::stdin(),
                std::io::stdout(),
            ),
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
fn asked(path: &[&str], invocation: &Invocation) -> Result<Option<ExitCode>, Unreadable> {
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
        // (roadmap M4.69): in the moment, after it, or by a unit admitted
        // to nothing.
        ["ask-signer", "early"] => {
            signer::ask(&signer::Mode::Early(one::<PathBuf>(invocation, 0)?))
        }
        ["ask-signer", "late"] => signer::ask(&signer::Mode::Late(one::<PathBuf>(invocation, 0)?)),
        ["ask-signer", "stranger"] => signer::ask(&signer::Mode::Stranger),
        // What a claim's script reads the journal by: read whole, and a line
        // waited for (`journal`).
        ["journal-cursor"] => journal::cursor_verb(),
        ["journal-says"] => journal::says_verb(&journal::SaysAsked::of(invocation)?),
        ["read-journal"] => journal::read_verb(&invocation.operand::<String>(0)?),
        ["journal-after"] => journal::after_verb(&journal::AfterAsked::of(invocation)?),
        // Whether the kernel lays a helper's layers for a process without
        // privileges (decision 0139).
        ["confinement"] => exited("confinement", confinement::asked(one(invocation, 0)?)),
        // systemd's manager asked through atomos's one client of it, its
        // answers as `systemctl show` writes them (D-20261223-0653).
        ["service-manager", question] => exited(
            "service-manager",
            service_manager::asked(
                atomos_dbus::address::SYSTEM_BUS,
                &service_manager::Question::of(question, invocation)?,
            ),
        ),
        // What reading the system from its slot costs, for a measurement
        // (measurement 0196).
        ["read-cost"] => read_cost::read_cost(&read_cost::Asked::of(invocation)?),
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
                one(invocation, 4)?,
            )
        }
        // What the machine's SSH server offers a client there.
        ["audit-ssh"] => ssh::audit(endpoint(invocation, 0)?),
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
            one(invocation, 0)?,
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
        // Memory no compressor shrinks, filled at memory's speed above a
        // machine's base, its own or a file's of a file system in memory:
        // the attack of `exhaustion:memory_bomb` and `memory_files`
        // (decision 0152).
        ["fill-memory"] => fill::fill_memory(optional::<PathBuf>(invocation, 0)?.as_deref()),
        ["flood-syns"] => probe::forged::flood_syns(
            (address(invocation, 0)?, endpoint(invocation, 1)?),
            (probe::forged::raw_sender, probe::forged::packet_receiver),
            &probe::forged::FLOOD,
        ),

        _ => return Ok(None),
    }))
}

/// `verify [CLAIMS]`: every claim of the file at `path` answered, broken and
/// mended where the boot asks it, the machine handed probed, and then the
/// daemon's line served -- 0 where every claim, the breaking run and the
/// probe held.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn verify(path: &Path) -> ExitCode {
    let Ok(contents) = std::fs::read_to_string(path) else {
        // Not a failed claim: a machine with no claims on it is a machine
        // nobody asked anything about, and saying that clearly is the answer.
        println!("TESTD nothing {} could not be read", path.display());
        return ExitCode::FAILURE;
    };

    let (mut claims, unreadable) = claim::read(&contents);
    claim::leave_out(
        &mut claims,
        &std::fs::read_to_string(LEFT_OUT).unwrap_or_default(),
    );
    // What a prober was handed, read -- and its DHCP client's scripts
    // written -- before a thread of the round below forks (§5d rule 36).
    let handed = probe::handed();
    let failing = std::fs::read_to_string(FAILING).unwrap_or_default();
    // Each operator's test asked with the files it places in place, placed
    // just before and removed after (roadmap M3.151).
    let attacking = Path::new(ATTACKING).exists();
    // Each attack made once the machine is back as it was before the
    // round's first (decision 0152).
    let attacks = attacks::Round::begun();
    let (held, failed) = round(
        &claims,
        (&unreadable, &failing, attacking),
        &Monotonic,
        attacks.asking(fixtures::ask),
    );

    // Asked for on this boot: every claim that held, broken, asked again, and
    // mended (Q-230) -- at once, or once told to on the daemon's line, where it
    // has one, so that a prober can finish asking first.
    let breakers = std::fs::read_to_string(breaking::BREAKERS).unwrap_or_default();
    let unbroken = std::fs::read_to_string(UNBROKEN).unwrap_or_default();
    let broke = !breaking::asked()
        || asked::present()
        || breaking::run_over(&claims, &held, (&breakers, &unbroken), systemd::MACHINE);

    // A machine handed another machine's claims, networks and wires is the
    // prober on the other end of them (Q-144): it asks what that machine
    // could only say was asked elsewhere.
    let probed = handed.is_none_or(|handed| probe::run_handed(&handed));

    // Asked on its line, where whoever runs the machine has one to the
    // daemon: a round of its own each time -- the machine after something was
    // done to it -- the breaking run, and one claim broken and mended while a
    // prober asks it.
    let mut rounds = 1;
    let mut one_by_one = breaking::OneByOne::new(&breakers, systemd::MACHINE);
    asked::serve(|command| match command {
        asked::Command::Round => {
            rounds += 1;
            println!("TESTD round {rounds}");
            // A round on the line is no start: its attacks are not made
            // again.
            let _ = round(&claims, (&[], &failing, false), &Monotonic, fixtures::ask);
        }
        asked::Command::Breaking if breaking::asked() => {
            let _ = breaking::run_over(&claims, &held, (&breakers, &unbroken), systemd::MACHINE);
        }
        asked::Command::Break(id) => {
            let found = claim::by_id(&claims, &id).ok_or_else(|| "no such claim".to_owned());
            let came = found.and_then(|claim| one_by_one.broke(claim));
            println!("{}", said("broke", &id, came));
        }
        asked::Command::Mend(id) => println!("{}", said("mended", &id, one_by_one.mended(&id))),
        // Started again cleanly, as an operator would: the daemon answers
        // on the way up as at the first boot. Said first, as nothing is
        // after.
        asked::Command::Reboot => {
            println!("TESTD rebooting");
            match answer::output_within(&["systemctl", "reboot"], REBOOTING) {
                Ok(ran) if ran.worked => {}
                Ok(ran) => println!("TESTD rebooting failed\t{}", ran.said.trim()),
                Err(why) => println!("TESTD rebooting failed\t{why}"),
            }
        }
        // Its access points, on a machine that joins a WLAN: off the air,
        // and on it again.
        asked::Command::Aired(on) => println!(
            "{}",
            said("air", if on { "on" } else { "off" }, radios::aired(on))
        ),
        // Each place it writes to full, and emptied again (Q-265).
        asked::Command::Full => full::fill_each(),
        // Which way out the world is reached by now (Q-272).
        asked::Command::Way(address) => way::tell(address),
        // One claim asked once, as the round asks it: what a link carries
        // while a way out is gone (Q-274).
        asked::Command::Ask(id) => println!("{}", asked_once(&claims, &id)),
        // What one call answers -- what the machine holds, read out: how
        // full its connection table is, around a flood (measurement 0097),
        // and what each part held at most, once a test asked everything of it
        // (decision 0099) -- said; the prober's commands, and the breaking
        // run on a boot that asks for none, nothing.
        asked => print!("{}", asked::answered(&asked, READ_FROM)),
    });
    if failed == 0 && probed && broke {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// How a server the prober runs itself as for one request ended: what
/// `what` could not do, said where socat leaves it.
#[expect(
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
/// could not accept, as [`atomos_journal::accepting`] says it, and what
/// placing a test's files did ([`fixtures`]).
#[track_caller]
pub(crate) fn say(priority: atomos_journal::Priority, line: &str) {
    atomos_journal::say(priority, line);
}

/// What came of breaking or mending the claim `id`, as the daemon says it:
/// `TESTD <word> <id>`, and after a tab why nothing was, where nothing was.
fn said(word: &str, id: &str, came: Result<(), String>) -> String {
    match came {
        Ok(()) => format!("TESTD {word} {id}"),
        Err(why) => format!("TESTD {word} {id}\t{why}"),
    }
}

/// Answer every claim, a line each and a summary -- asking again what the
/// machine does, while it fails, until it has settled ([`settling`]) -- with
/// a line for each line of the claims file that could not be read. Each
/// claim's line is said as soon as its answer is final, so that whoever
/// watches sees every claim as it is answered rather than all of them at the
/// end. The machine is asked by `ask` and settles by `clock`: its own
/// [`answer::about`] and [`Monotonic`], a test's in tests. The attacks are a
/// round of their own, after every other claim -- asked where `attacking`,
/// each said to be that round's where not. Which claims held, and how many
/// failed.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn round(
    claims: &[claim::Claim],
    (unreadable, failing, attacking): (&[claim::Unreadable], &str, bool),
    clock: &impl settling::Clock,
    ask: impl Fn(&claim::Claim) -> answer::Answer,
) -> (Vec<bool>, usize) {
    for bad in unreadable {
        println!("TESTD failed <line {}>\t{}", bad.line, bad.why);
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
        claim.live
            && !atomos_test_world::selection::any_names(failing, &claim.id)
            && standing(answer) != settling::Standing::Settled
    };
    // The operator's own tests are asked once, as the machine has come up:
    // after what it does has settled -- a test asked of another machine of
    // its project, once the networks they share answer it. Every other claim
    // is asked now, and said at once where nothing would change its answer.
    let mut answers: Vec<Option<answer::Answer>> = vec![None; claims.len()];
    // How long each claim's last asking took, which its line says.
    let took = std::cell::RefCell::new(std::collections::BTreeMap::new());
    let timed = |index: usize, claim: &claim::Claim| {
        let started = clock.now();
        let answer = ask(claim);
        took.borrow_mut()
            .insert(index, clock.now().saturating_duration_since(started));
        answer
    };
    let told = |index: usize, claim: &claim::Claim, answer: &answer::Answer| {
        let took = took.borrow().get(&index).copied().unwrap_or_default();
        println!("{}", line_of(claim, answer, took));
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
            told(index, claim, &answer);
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
        |(index, claim), answer| told(*index, claim, answer),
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
            told(index, claim, &answer);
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
                    answer::Answer::Elsewhere(THE_ATTACK_ROUND)
                };
                told(index, claim, &answer);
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
    println!(
        "TESTD summary {} answered, {failed} failed, {} elsewhere, {} unbuilt",
        count("ok"),
        count("elsewhere"),
        count("unbuilt")
    );
    evidence::said("the round");
    (held, failed)
}

/// What `readout` asks the machine for, said: how full the connection table
/// under `netfilter` is, or what each part of `machine` held at most -- a
/// line each.
pub(crate) fn read_out(
    readout: asked::ReadOut,
    (netfilter, machine): (&str, &memory::Machine<'_>),
) -> String {
    match readout {
        asked::ReadOut::Tracked => tracked::said(tracked::read(netfilter)),
        asked::ReadOut::Memory => memory::told(machine).join("\n"),
    }
}

/// The line the claim `id` is said by on the daemon's line, asked once --
/// or said to be none of the machine's.
fn asked_once(claims: &[claim::Claim], id: &str) -> String {
    match claim::by_id(claims, id) {
        Some(claim) => {
            let started = std::time::Instant::now();
            let answer = fixtures::ask(claim);
            line_of(claim, &answer, started.elapsed())
        }
        None => format!("TESTD failed {id} [-]\tnot asked: no such claim"),
    }
}

/// One claim's answer as the daemon says it, asking it having taken
/// `took`. The origin travels with the answer: a claim that failed is a line
/// somebody wrote, and the first question is always which one (§6).
fn line_of(claim: &claim::Claim, answer: &answer::Answer, took: std::time::Duration) -> String {
    answer.line(
        atomos_test_world::answer::Speaker::Machine,
        claim,
        (None, took),
    )
}

/// `ask-time ADDRESS`: whether the clock there answers a time request, as
/// a client asks it -- what the prober runs in a network's namespace to ask
/// the machine's clock from there.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn asking_the_time(address: Ipv4Addr) -> ExitCode {
    match answer::asked_for_the_time(SocketAddrV4::new(address, answer::NTP)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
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
    use atomos_testd::command_line::COMMAND_LINE;
    use atomos_testkit::command_line::started;

    use crate::answer::Answer;
    use crate::settling::tests::Moved;
    use crate::settling::{Clock as _, DAEMON_PAUSE, SETTLING};

    /// The commands `argv` -- a command line a prober, a breaker or socat
    /// starts this daemon with, `program` among its words -- reaches by the
    /// tree, each by its name, the root's left out: what follows `program`
    /// read as this daemon's words.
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
        let (claims, unreadable) = crate::claim::read(claims);
        let clock = Moved::new();
        let started = clock.now();
        let asked = RefCell::new(Vec::<String>::new());
        let ask = |claim: &crate::claim::Claim| {
            let before = asked.borrow().iter().filter(|id| **id == claim.id).count();
            asked.borrow_mut().push(claim.id.clone());
            answers(&claim.id, before, &clock)
        };
        let (held, failed) = super::round(&claims, (&unreadable, failing, attacking), &clock, ask);
        (held, failed, asked.into_inner(), clock.now() - started)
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

    /// Verifies: M0.55. Technique: scenario -- a first pass that outlasts
    /// the window. Oracle: specification (the window counts from the
    /// pass's end).
    #[test]
    fn a_live_claim_failing_in_a_first_pass_longer_than_settling_is_asked_again_and_holds() {
        // Finding L: on an emulated processor the first pass outlasts the
        // whole window. The clock arriving claim fails on its first ask, and
        // the walk of the filesystem after it takes longer than the machine
        // is given; the window counts from the end of the pass, so the clock
        // is asked again and holds.
        let claims = "time:synchronised\t4\ttime:-\tclock-synchronised\n\
                      hardening:no_private_keys\t2\thardening:-\tfile-exists\t/\n";
        let (held, failed, asked, _) =
            round_of(claims, ("", false), |id, before, clock| match id {
                "time:synchronised" if before == 0 => Answer::Failed("states , reach ,".to_owned()),
                "hardening:no_private_keys" => {
                    // The long run's took about 107 s, nearly twice the window.
                    clock.advance(SETTLING * 2);
                    Answer::Ok
                }
                _ => Answer::Ok,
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

    /// Verifies: M0.55. Technique: decision-table -- a live claim, a file's,
    /// one told failing, an operator's test. Oracle: specification (only a
    /// live claim is asked again, for the whole window).
    #[test]
    fn a_failing_claim_is_asked_again_only_where_it_is_live_and_not_told_failing() {
        // A file's claim, one the test says fails where it runs, and an
        // operator's test are each asked once; the live claim that never
        // holds is asked once a pause for the whole window, and said as it
        // last answered. The operator's test is asked last.
        let claims = "networks:up/private\t3\tnetworks:1\tlink-up\tprivate\n\
                      tests:reach\t4\ttests:1\tcommand\ttrue\n\
                      system:hostname\t2\tsystem:-\tfile-exists\t/etc/hostname\n\
                      dns:reaches/9.9.9.9\t4\tdns:-\tresolves\t9.9.9.9\n\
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

    /// Verifies: M3.294. Technique: partition -- attacks asked and not.
    /// Oracle: specification (decision 0152 as amended 2026-12-25).
    #[test]
    fn the_attacks_are_a_round_of_their_own_asked_only_where_the_start_asks_it() {
        // Decision 0152, amended 2026-12-25: the attacks took 17 to 50 s of
        // every test machine's start, and its memory and its workload, which
        // the claims and tests beside it met. Asked, the attacks come after
        // every other claim, the operator's tests among them, each once --
        // one that fails is no claim of the machine's settling, and is not
        // made again. Not asked, none is made, and each is said to be the
        // round's: neither held nor failed.
        let claims = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\ttrue\n\
                      tests:reach\t4\ttests:1\tcommand\ttrue\n\
                      system:hostname\t2\tsystem:-\tfile-exists\t/etc/hostname\n";
        let (held, failed, asked, took) = round_of(claims, ("", true), |id, _, _| {
            if id == "exhaustion:fork_bomb" {
                Answer::Failed("the base stalled".to_owned())
            } else {
                Answer::Ok
            }
        });
        assert_eq!(held, [false, true, true]);
        assert_eq!(failed, 1);
        assert_eq!(
            asked,
            ["system:hostname", "tests:reach", "exhaustion:fork_bomb"]
        );
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
        let (held, failed, asked, _) = round_of(claims, ("", false), |_, _, _| Answer::Ok);
        assert_eq!(held, [false, true, true]);
        assert_eq!(failed, 0);
        assert_eq!(asked, ["system:hostname", "tests:reach"]);
    }

    /// Verifies: M0.57. Technique: partition -- an unbuilt claim beside a
    /// holding one. Oracle: specification (unbuilt is never settled).
    #[test]
    fn a_live_claim_about_unbuilt_work_is_said_at_once_and_never_waited_for() {
        // PF-1: a claim declared unbuilt -- then journal sealing, now a
        // backup where the vault does not open at boot -- held every round
        // the whole minute, for an answer that could only move from
        // `unbuilt` to `ok`. Asked once, and the round over with its first
        // pass.
        let claims = "backup:endpoint\t3\tbackup:-\tunbuilt\tnot built\tlink-up\tx\n\
                      tests:reach\t4\ttests:1\tcommand\ttrue\n";
        let (held, failed, asked, took) = round_of(claims, ("", false), |id, _, _| {
            if id == "backup:endpoint" {
                Answer::Unbuilt("not built".to_owned())
            } else {
                Answer::Ok
            }
        });
        assert_eq!(held, [false, true]);
        assert_eq!(failed, 0);
        assert_eq!(asked, ["backup:endpoint", "tests:reach"]);
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
    }

    /// Verifies: M0.55, M0.57. Technique: scenario -- a claim that holds
    /// once its link is up, beside an unbuilt one. Oracle: specification.
    #[test]
    fn a_failing_then_holding_claim_still_settles_beside_one_about_unbuilt_work() {
        // The window is kept open for the claim that fails while the
        // machine arrives -- what settling exists for -- and the claim about
        // unbuilt work is asked once more as it ends, holding by then.
        let claims = "networks:up/private\t3\tnetworks:1\tlink-up\tprivate\n\
                      backup:endpoint\t3\tbackup:-\tunbuilt\tnot built\tlink-up\tx\n";
        let (held, failed, asked, took) =
            round_of(claims, ("", false), |id, before, _| match (id, before) {
                ("networks:up/private", 0..=4) => Answer::Failed("no carrier".to_owned()),
                ("backup:endpoint", 0) => Answer::Unbuilt("not built".to_owned()),
                _ => Answer::Ok,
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

    /// Verifies: Q-274. Technique: partition -- a claim of the file's and an
    /// id that is none. Oracle: specification (the answer line,
    /// `atomos_test_world::answer`).
    #[test]
    fn one_claim_is_asked_once_by_its_id_and_none_that_is_not_there() {
        let (claims, _) = crate::claim::read(
            "links:carries/ber-ham\t4\tlinks.between:3\tpath-is\t/\tdirectory\n",
        );
        // Said on the daemon's line: that it holds, and that the other is
        // none of the machine's.
        let held = super::asked_once(&claims, "links:carries/ber-ham");
        assert!(
            held.starts_with("TESTD ok links:carries/ber-ham [links.between:3]\t\ttook="),
            "{held}"
        );
        assert_eq!(
            super::asked_once(&claims, "links:carries/ber-muc"),
            "TESTD failed links:carries/ber-muc [-]\tnot asked: no such claim"
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command told what
    /// it needs but unable to do it: a DHCP server on a card there is none
    /// of, a time asked where no request may be sent (the broadcast
    /// address, refused a socket that did not ask for it), a provider whose
    /// terms are not there, a claims file that is not there; and a
    /// listener told no ports, which listens on nothing and is done.
    /// Oracle: specification (each command's exit status, 1 for what could
    /// not be done).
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
            &["ask-time", "255.255.255.255"],
            &["serve-update", "127.0.0.1:0", "/nonexistent/provider"],
            &["verify", "/nonexistent/expectations"],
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
    /// command, which only a hand-made invocation is, and one whose
    /// operand is not the type the tree reads it as. Oracle: specification
    /// (the tree's usage status).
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

    /// Verifies: Q-230. Technique: partition -- a break that came, a mend
    /// that did not. Oracle: specification (`TESTD <word> <id>`, a tab and
    /// why).
    #[test]
    fn what_came_of_a_break_is_said_with_why_nothing_was() {
        assert_eq!(super::said("broke", "dns:x", Ok(())), "TESTD broke dns:x");
        assert_eq!(
            super::said("mended", "dns:x", Err("no such claim".to_owned())),
            "TESTD mended dns:x\tno such claim"
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- served and not.
    /// Oracle: specification (0 where it served, 1 where it could not).
    #[test]
    fn a_server_for_one_request_exits_as_it_answered() {
        assert_eq!(
            exit(super::exited("serve-page", Ok(()))),
            exit(std::process::ExitCode::SUCCESS)
        );
        assert_eq!(
            exit(super::exited("serve-page", Err("no pages".to_owned()))),
            exit(std::process::ExitCode::FAILURE)
        );
    }

    /// Verifies: M3.14. Technique: partition -- the connection table and
    /// the parts' memory. Oracle: specification (each readout's lines).
    #[test]
    fn a_readout_on_the_line_says_the_table_or_each_part_s_memory() {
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
        let read_out = |readout| super::read_out(readout, (&netfilter, &machine));
        assert_eq!(
            read_out(crate::asked::ReadOut::Tracked),
            "TESTD tracked 3 131072"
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
}
