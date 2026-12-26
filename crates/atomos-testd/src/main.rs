// SPDX-License-Identifier: Apache-2.0

//! The assertion daemon running inside the guest.
//!
//! It reads the claims the build derived from the configuration, asks the
//! machine about each of them, and says what it found. It is in **test images
//! only**: a shipped image contains neither this binary nor anything that
//! talks to it ([§5](../../../CONTRIBUTING.md)).
//!
//! That is also why it runs without the hardening baseline every other unit
//! gets. A checker confined to what the hardening allows it to see would be
//! answering a different question from the one it was asked — and it is in no
//! image an operator ever boots.
//!
//! Handed another machine's claims through QEMU's firmware configuration
//! device, it is also the prober on the other end of that machine's wires
//! (Q-144, [`probe`]): what the machine itself can only say is asked
//! elsewhere -- a port from a network, traffic between two -- it asks from
//! there. To be the network a machine joins and what a probe reaches, it runs
//! itself again inside a network namespace, as `serve-dhcp` and `listen`; to
//! be the world's resolvers, over UDP, TCP and TLS, as `serve-dns` ([`dns`]);
//! and to be the provider the machine keeps its domain with, as
//! `serve-update` and, behind socat's TLS, `serve-provider` ([`provider`]); and to be the server of a page the
//! project's tests ask the machine for, behind socat's TLS again, as
//! `serve-page` ([`page`]). On a machine that joins a WLAN it stands
//! for the access point, as `air`: a simulated radio of its own, bridged to
//! the prober's wire ([`radios`]). A TLS server of the machine's it audits
//! from there as `audit-tls` ([`tls`]); and a handshake from a forged
//! source, and a flood of them, it sends and watches for there as
//! `send-syn`, `watch-segments` and `flood-syns` ([`probe::forged`]). And
//! on the machine itself it runs the ingress program in a process of its
//! own as `xdp-stopped`, which it stops and continues as the runs go on
//! (`xdp-verdicts`).
//!
//! The format it reads and the report it writes are one document,
//! [`docs/boot/testd.md`](../../../docs/boot/testd.md), and one definition,
//! `atomos-test-world`'s, which the build writes the claims with and `atomos
//! test` reads the report with: the one crate both sides of §5 may reach.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod answer;
mod asked;
mod breaking;
mod confinement;
mod desktop;
mod dhcp;
mod disc;
mod dns;
mod fixtures;
mod full;
mod handshake;
mod hardware;
mod ingress;
mod journal;
mod page;
mod probe;
mod provider;
mod radios;
mod restricted;
mod settling;
mod systemd;
mod tls;
mod tracked;
mod tunnels;
mod way;

use std::process::ExitCode;

use atomos_test_world::answer::{Answer, Speaker, told};
use atomos_test_world::claim::{self, Claim};

use self::settling::Monotonic;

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
/// beginning of ids ending in `/` or `:`, apart by spaces or lines: a
/// system credential, as
/// [`LEFT_OUT`] is. Each is asked and said as any other, and only not waited
/// for while the machine settles, which a claim that cannot hold there would
/// hold up to the end every round.
const FAILING: &str = "/run/credentials/@system/atomos.failing";

/// How long `systemctl reboot` is given to hand the reboot to systemd, which
/// is all it does before it returns.
const REBOOTING: std::time::Duration = std::time::Duration::from_secs(30);

/// Where the kernel says how full its connection table is, and how large.
const TRACKED: &str = "/proc/sys/net/netfilter";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // A program started with no name at all has no arguments after it.
    if atomos_version::asked(arguments.get(1..).unwrap_or_default()) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    if let Some(ended) = subcommand(&arguments) {
        return ended;
    }
    let path = arguments
        .get(1)
        .cloned()
        .unwrap_or_else(|| CLAIMS.to_owned());

    let Ok(contents) = std::fs::read_to_string(&path) else {
        // Not a failed claim: a machine with no claims on it is a machine
        // nobody asked anything about, and saying that clearly is the answer.
        println!("TESTD nothing {path} could not be read");
        return ExitCode::FAILURE;
    };

    let (mut claims, unreadable) = claim::read(&contents);
    claim::leave_out(
        &mut claims,
        &std::fs::read_to_string(LEFT_OUT).unwrap_or_default(),
    );
    // What a prober was handed, read -- and its DHCP client's scripts
    // written -- before the thread below forks (§5d rule 36).
    let handed = probe::handed();
    // The test's own devices in the machine's tunnels, before anything is
    // asked through them (Q-251).
    tunnels::keep(std::path::Path::new(tunnels::DEVICES));
    let failing = std::fs::read_to_string(FAILING).unwrap_or_default();
    // Each operator's test asked with the files it places in place, placed
    // just before and removed after (roadmap M3.151).
    let (held, failed) = round(&claims, (&unreadable, &failing), &Monotonic, fixtures::ask);

    // Asked for on this boot: every claim that held, broken, asked again, and
    // mended (Q-230) -- at once, or once told to on the daemon's line, where it
    // has one, so that a prober can finish asking first.
    let breakers = std::fs::read_to_string(breaking::BREAKERS).unwrap_or_default();
    let unbroken = std::fs::read_to_string(UNBROKEN).unwrap_or_default();
    let broke = !breaking::asked(std::path::Path::new(breaking::CMDLINE))
        || asked::present(std::path::Path::new(asked::PORT))
        || breaking::run_over(&claims, &held, (&breakers, &unbroken), systemd::FORGET);

    // A machine handed another machine's claims, networks and wires is the
    // prober on the other end of them (Q-144): it asks what that machine
    // could only say was asked elsewhere.
    let probed = handed.is_none_or(|handed| probe::run_handed(&handed));

    // Asked on its line, where whoever runs the machine has one to the
    // daemon: a round of its own each time -- the machine after something was
    // done to it -- the breaking run, and one claim broken and mended while a
    // prober asks it.
    let mut rounds = 1;
    let mut one_by_one = breaking::OneByOne::new(&breakers, systemd::FORGET);
    asked::serve(|command| match command {
        asked::Command::Round => {
            rounds += 1;
            println!("TESTD round {rounds}");
            let _ = round(&claims, (&[], &failing), &Monotonic, fixtures::ask);
        }
        asked::Command::Breaking if breaking::asked(std::path::Path::new(breaking::CMDLINE)) => {
            let _ = breaking::run_over(&claims, &held, (&breakers, &unbroken), systemd::FORGET);
        }
        asked::Command::Break(id) => reply(
            "broke",
            &id,
            claim::by_id(&claims, &id).map_or_else(
                || Err("no such claim".to_owned()),
                |claim| one_by_one.broke(claim),
            ),
        ),
        asked::Command::Mend(id) => reply("mended", &id, one_by_one.mended(&id)),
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
        asked::Command::Aired(on) => reply("air", if on { "on" } else { "off" }, radios::aired(on)),
        // Each place it writes to full, and emptied again (Q-265).
        asked::Command::Full => full::fill_each(),
        // Which way out the world is reached by now (Q-272).
        asked::Command::Way(address) => way::tell(address),
        // How full the connection table is, around a flood (measurement
        // 0097).
        asked::Command::Tracked => println!("{}", tracked::said(tracked::read(TRACKED))),
        // One claim asked once, as the round asks it: what a link carries
        // while a way out is gone (Q-274).
        asked::Command::Ask(id) => asked_once(&claims, &id),
        asked::Command::Breaking
        | asked::Command::At(..)
        | asked::Command::Gone(_)
        | asked::Command::Back(_) => {}
    });
    if failed == 0 && probed && broke {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What the prober runs inside a network namespace: this daemon again, to
/// be the network a machine joins, or to be what a probe reaches -- how it
/// ended, or none where `arguments` name no such command.
fn subcommand(arguments: &[String]) -> Option<ExitCode> {
    let rest = arguments.get(2..).unwrap_or_default();
    Some(match arguments.get(1).map(String::as_str) {
        Some("serve-dhcp") => serving(rest),
        Some("listen") => listening(rest),
        Some("serve-dns") => answering(rest),
        Some("serve-update") => updating(rest),
        Some("serve-provider") => {
            let answered = provider::serve_request(rest, std::io::stdin(), std::io::stdout());
            exited("serve-provider", answered)
        }
        Some("serve-page") => {
            let answered = page::serve_request(rest, std::io::stdin(), std::io::stdout());
            exited("serve-page", answered)
        }
        Some("ask-time") => asking_the_time(rest),
        // What a claim's script reads the journal by: read whole, and a line
        // waited for (`journal`).
        Some("journal-cursor") => journal::cursor_verb(rest),
        Some("journal-says") => journal::says_verb(rest),
        Some("read-journal") => journal::read_verb(rest),
        Some("journal-after") => journal::after_verb(rest),
        // Whether the kernel lays a helper's layers for a process without
        // privileges (decision 0139).
        Some("confinement") => exited("confinement", confinement::asked(rest)),
        // The world's time servers' requests, handed on to them once the
        // world's clock was set (decision 0132).
        Some("serve-time") => probe::clock::serve_time(rest),
        // The ingress program run in a process of its own, which the daemon
        // stops and continues as it runs (`xdp-verdicts`).
        Some(ingress::STOPPED_RUNS) => exited(ingress::STOPPED_RUNS, ingress::stopped_runs(rest)),
        // What a server of the machine's shows a client there (Q-249).
        Some("audit-tls") => tls::audit(rest),
        // And on a machine that joins a WLAN, the access points the test
        // stands for, before NetworkManager looks for them.
        Some("air") => radios::air(rest),
        // How long a connection to the machine takes, as a client waits for
        // it (Q-256).
        Some("time-connections") => probe::timing::time_connections(rest),
        // A SYN from a source of the prober's choosing, what answers one,
        // and a flood of them while a client connects beside it.
        Some("send-syn") => probe::forged::send_syn(rest, probe::forged::raw_sender),
        Some("watch-segments") => probe::forged::watch_segments(
            rest,
            probe::forged::packet_receiver,
            probe::forged::ANSWERED_WITHIN,
        ),
        // A flood of DHCP discoveries for made-up hardware addresses, sent in
        // the manner its argument says, while a client asks beside it
        // (decision 0086).
        Some("flood-discoveries") => probe::starvation::flood_discoveries(
            rest,
            probe::starvation::packet_socket,
            (
                &probe::starvation::STARVATION,
                probe::clock::counting(std::path::Path::new(probe::clock::PORT)),
            ),
        ),
        Some("flood-syns") => probe::forged::flood_syns(
            rest,
            (probe::forged::raw_sender, probe::forged::packet_receiver),
            &probe::forged::FLOOD,
        ),
        _ => return None,
    })
}

/// Whether the claim `id` is one of those [`FAILING`] names: itself, or
/// one a name ending in `/` or `:` begins -- not every id a name happens to
/// begin, which would take a claim's settling from a claim nobody named.
fn told_failing(failing: &str, id: &str) -> bool {
    failing
        .split_whitespace()
        .any(|named| id == named || (named.ends_with(['/', ':']) && id.starts_with(named)))
}

/// How a server the prober runs itself as for one request ended: what
/// `what` could not do, said where socat leaves it.
fn exited(what: &str, came: Result<(), String>) -> ExitCode {
    match came {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{what}: {why}");
            ExitCode::FAILURE
        }
    }
}

/// A line on the daemon's standard error, after the prefix `sd-daemon(3)`
/// names for its priority: what a server the prober runs itself as could not
/// accept, as [`atomos_journal::accepting`] says it.
fn say(priority: atomos_journal::Priority, line: &str) {
    eprintln!("{priority}{line}");
}

/// What came of breaking or mending the claim `id`, answered on the
/// daemon's line ([`said`]).
fn reply(word: &str, id: &str, came: Result<(), String>) {
    println!("{}", said(word, id, came));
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
/// [`answer::about`] and [`Monotonic`], a test's in tests. Which
/// claims held, and how many failed.
fn round(
    claims: &[Claim],
    (unreadable, failing): (&[claim::Error], &str),
    clock: &impl settling::Clock,
    ask: impl Fn(&Claim) -> Answer,
) -> (Vec<bool>, usize) {
    for bad in unreadable {
        println!("TESTD failed <line {}>\t{bad}", bad.line());
    }

    // What a file says does not change while the machine settles; what the
    // machine does may. Only those are asked again, and only while they fail
    // -- and not those the test said fail where it runs. One about what
    // nothing builds yet is never waited for: its answer can only move from
    // `unbuilt` to `ok`, on which no verdict rests (PF-1). It is asked once
    // more as the window kept open for what failed ends, where one is.
    let standing = |answer: &Answer| match answer {
        Answer::Failed(_) => settling::Standing::Awaited,
        Answer::Unbuilt(_) => settling::Standing::Provisional,
        _ => settling::Standing::Settled,
    };
    let unsettled = |claim: &Claim, answer: &Answer| {
        claim.live()
            && !told_failing(failing, &claim.id)
            && standing(answer) != settling::Standing::Settled
    };
    // The operator's own tests are asked once, as the machine has come up:
    // after what it does has settled -- a test asked of another machine of
    // its project, once the networks they share answer it. Every other claim
    // is asked now, and said at once where nothing would change its answer.
    let mut answers: Vec<Option<Answer>> = vec![None; claims.len()];
    let mut unsettled_answers = Vec::new();
    for (index, claim) in claims.iter().enumerate() {
        if claim.operators() {
            continue;
        }
        let answer = ask(claim);
        if unsettled(claim, &answer) {
            unsettled_answers.push(((index, claim), answer));
        } else {
            tell(claim, &answer);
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
        |(_, claim)| Some(ask(claim)),
        |(_, claim), answer| tell(claim, answer),
    );
    for ((index, _), answer) in unsettled_answers {
        answers[index] = Some(answer);
    }
    // What is left: the operator's own tests, asked now.
    let answers: Vec<Answer> = claims
        .iter()
        .zip(answers)
        .map(|(claim, answer)| {
            answer.unwrap_or_else(|| {
                let answer = ask(claim);
                tell(claim, &answer);
                answer
            })
        })
        .collect();

    let held: Vec<bool> = answers.iter().map(Answer::holds).collect();
    let count = |which: fn(&Answer) -> bool| answers.iter().filter(|answer| which(answer)).count();
    let failed = count(|answer| matches!(answer, Answer::Failed(_))) + unreadable.len();
    println!(
        "TESTD summary {} answered, {failed} failed, {} elsewhere, {} unbuilt",
        count(Answer::holds),
        count(|answer| matches!(answer, Answer::Elsewhere(_))),
        count(|answer| matches!(answer, Answer::Unbuilt(_)))
    );
    (held, failed)
}

/// The claim `id` asked once and said, or said to be none of the machine's.
fn asked_once(claims: &[Claim], id: &str) {
    match claim::by_id(claims, id) {
        Some(claim) => tell(claim, &fixtures::ask(claim)),
        None => println!(
            "{}",
            told(
                Speaker::Machine,
                id,
                "-",
                &Answer::Failed("not asked: no such claim".to_owned())
            )
        ),
    }
}

/// One claim's answer, said as the daemon says it. The origin travels with
/// the answer: a claim that failed is a line somebody wrote, and the first
/// question is always which one (§6).
fn tell(claim: &Claim, answer: &Answer) {
    println!(
        "{}",
        told(Speaker::Machine, &claim.id, &claim.origin, answer)
    );
}

/// `serve-dhcp <device> <own> <address> <prefix> <taken>`.
fn serving(arguments: &[String]) -> ExitCode {
    let parsed = match arguments {
        [device, own, address, prefix, taken] => own
            .parse()
            .ok()
            .zip(address.parse().ok())
            .zip(prefix.parse().ok())
            .map(|((own, address), prefix)| {
                (
                    device.as_str(),
                    dhcp::Offer {
                        own,
                        address,
                        prefix,
                    },
                    taken,
                )
            }),
        _ => None,
    };
    let Some((device, offer, taken)) = parsed else {
        eprintln!(
            "serve-dhcp <device> <own address> <address handed out> <prefix> <file it is written \
             to>"
        );
        return ExitCode::FAILURE;
    };
    // It serves until it cannot: it ends only by a failure.
    let Err(why) = dhcp::serve(device, offer, std::path::Path::new(taken));
    eprintln!("serve-dhcp: {why}");
    ExitCode::FAILURE
}

/// `listen <address> <tcp/port or udp/port>...`.
fn listening(arguments: &[String]) -> ExitCode {
    let parsed = arguments
        .split_first()
        .and_then(|(address, ports)| Some((address.parse().ok()?, ports)));
    let Some((address, ports)) = parsed else {
        eprintln!("listen <address> <tcp/port or udp/port>...");
        return ExitCode::FAILURE;
    };
    match probe::crossing::listen(address, ports) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("listen: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `ask-time <address>`: whether the clock there answers a time request,
/// as a client asks it -- what the prober runs in a network's namespace to
/// ask the machine's clock from there.
fn asking_the_time(arguments: &[String]) -> ExitCode {
    let Some(address) = arguments
        .first()
        .and_then(|address| address.parse::<std::net::Ipv4Addr>().ok())
    else {
        eprintln!("ask-time <address>");
        return ExitCode::FAILURE;
    };
    match answer::asked_for_the_time(std::net::SocketAddrV4::new(address, answer::NTP)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// `serve-update <address:port> <directory>`: the zone's primary server of
/// the provider whose terms are in the directory.
fn updating(arguments: &[String]) -> ExitCode {
    let [at, directory] = arguments else {
        eprintln!("serve-update <address:port> <the provider's directory>");
        return ExitCode::FAILURE;
    };
    let directory = std::path::Path::new(directory);
    let (listener, terms) = match provider::bound(at, directory) {
        Ok(bound) => bound,
        Err(why) => {
            eprintln!("serve-update: {why}");
            return ExitCode::FAILURE;
        }
    };
    // It serves until it cannot: it ends only by a failure.
    let Err(why) = provider::serving(listener.incoming(), at, &terms, directory);
    eprintln!("serve-update: {why}");
    ExitCode::FAILURE
}

/// `serve-dns <address> <zone> [<certificate> <key>]`: over TLS too where
/// the world's certificate and its key are named.
fn answering(arguments: &[String]) -> ExitCode {
    let Some((address, zone, certified)) = answering_told(arguments) else {
        eprintln!("serve-dns <address> <the world's zone> [<the world's certificate> <its key>]");
        return ExitCode::FAILURE;
    };
    // It answers until it cannot: it ends only by a failure.
    let Err(why) = dns::serve(address, &zone, certified);
    eprintln!("serve-dns: {why}");
    ExitCode::FAILURE
}

/// The world's certificate's file and its key's, where a resolver is told
/// to answer over TLS.
type Certified<'a> = Option<(&'a std::path::Path, &'a std::path::Path)>;

/// What `serve-dns` is told: the address, the world's zone as its file
/// holds it, and the certificate's and the key's files, where both are
/// named -- or none, for arguments that are not these.
fn answering_told(arguments: &[String]) -> Option<(std::net::Ipv4Addr, String, Certified<'_>)> {
    let certified = match arguments.get(2..).unwrap_or_default() {
        [] => None,
        [certificate, key] => Some((std::path::Path::new(certificate), std::path::Path::new(key))),
        _ => return None,
    };
    let address = arguments.first()?.parse().ok()?;
    let zone = std::fs::read_to_string(arguments.get(1)?).ok()?;
    Some((address, zone, certified))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use atomos_test_world::answer::Answer;
    use atomos_test_world::claim::Claim;

    use crate::settling::tests::Moved;
    use crate::settling::{Clock as _, DAEMON_PAUSE, SETTLING};

    /// The claim `id` of `kind` with `fields`, a test's, at level 3, read
    /// from its line as the daemon reads the claims file: why not, where
    /// the line is no claim.
    pub(crate) fn read(id: &str, kind: &str, fields: &[&str]) -> Result<Claim, String> {
        let line = [id, "3", "tests:1", kind]
            .iter()
            .chain(fields)
            .map(|field| atomos_test_world::escape(field))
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

    /// A round over `claims`, each answered by `answers` from its id and how
    /// often it was asked before, on a clock that only the round's pauses
    /// and `answers` move: which held, how many failed, the ids in the
    /// order they were asked, and how long the round took on that clock.
    fn round_of(
        claims: &str,
        failing: &str,
        answers: impl Fn(&str, usize, &Moved) -> Answer,
    ) -> (Vec<bool>, usize, Vec<String>, std::time::Duration) {
        let (claims, unreadable) = atomos_test_world::claim::read(claims);
        let clock = Moved::new();
        let started = clock.now();
        let asked = RefCell::new(Vec::<String>::new());
        let ask = |claim: &atomos_test_world::claim::Claim| {
            let before = asked.borrow().iter().filter(|id| **id == claim.id).count();
            asked.borrow_mut().push(claim.id.clone());
            answers(&claim.id, before, &clock)
        };
        let (held, failed) = super::round(&claims, (&unreadable, failing), &clock, ask);
        (held, failed, asked.into_inner(), clock.now() - started)
    }

    #[test]
    fn a_live_claim_failing_in_a_first_pass_longer_than_settling_is_asked_again_and_holds() {
        // Finding L: on an emulated processor the first pass outlasts the
        // whole window. The clock arriving claim fails on its first ask, and
        // the walk of the filesystem after it takes longer than the machine
        // is given; the window counts from the end of the pass, so the clock
        // is asked again and holds.
        let claims = "time:synchronised\t4\ttime:-\tntp-answers\t127.0.0.1\n\
                      hardening:no_private_keys\t2\thardening:-\tno-private-keys\t/\n";
        let (held, failed, asked, _) = round_of(claims, "", |id, before, clock| match id {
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

    #[test]
    fn a_failing_claim_is_asked_again_only_where_it_is_live_and_not_told_failing() {
        // A file's claim, one the test says fails where it runs, and an
        // operator's test are each asked once; the live claim that never
        // holds is asked once a pause for the whole window, and said as it
        // last answered. The operator's test is asked last.
        let claims = "networks:up/private\t3\tnetworks:1\tcommand-succeeds\ttrue\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n\
                      system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n\
                      dns:reaches/9.9.9.9\t4\tdns:-\tntp-answers\t9.9.9.9\n\
                      broken\n";
        let (held, failed, asked, took) = round_of(claims, "dns:", |id, before, _| {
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
    fn a_live_claim_about_unbuilt_work_is_said_at_once_and_never_waited_for() {
        // PF-1: journal sealing, declared unbuilt, held every round of a
        // machine with a journal on a pool the whole minute -- for an answer
        // that could only move from `unbuilt` to `ok`. Asked once, and the
        // round over with its first pass.
        let claims = "journal:sealed\t3\tjournal:-\tunbuilt\tnot built\tmachine-id-kept\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n";
        let (held, failed, asked, took) = round_of(claims, "", |id, _, _| {
            if id == "journal:sealed" {
                Answer::Unbuilt("not built".to_owned())
            } else {
                Answer::Ok
            }
        });
        assert_eq!(held, [false, true]);
        assert_eq!(failed, 0);
        assert_eq!(asked, ["journal:sealed", "tests:reach"]);
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
    }

    #[test]
    fn a_failing_then_holding_claim_still_settles_beside_one_about_unbuilt_work() {
        // The window is kept open for the claim that fails while the
        // machine arrives -- what settling exists for -- and the claim about
        // unbuilt work is asked once more as it ends, holding by then.
        let claims = "networks:up/private\t3\tnetworks:1\tcommand-succeeds\ttrue\n\
                      journal:sealed\t3\tjournal:-\tunbuilt\tnot built\tmachine-id-kept\n";
        let (held, failed, asked, took) =
            round_of(claims, "", |id, before, _| match (id, before) {
                ("networks:up/private", 0..=4) => Answer::Failed("no carrier".to_owned()),
                ("journal:sealed", 0) => Answer::Unbuilt("not built".to_owned()),
                _ => Answer::Ok,
            });
        assert_eq!(held, [true, true]);
        assert_eq!(failed, 0);
        let mut expected = vec!["networks:up/private", "journal:sealed"];
        expected.extend(std::iter::repeat_n("networks:up/private", 5));
        expected.push("journal:sealed");
        assert_eq!(asked, expected);
        // Five pauses: the window ended when the link came up.
        assert_eq!(took, DAEMON_PAUSE * 5);
    }

    #[test]
    fn one_claim_is_asked_once_by_its_id_and_none_that_is_not_there() {
        let (claims, _) = atomos_test_world::claim::read(
            "links:carries/ber-ham\t4\tlinks.between:3\tpath-is\t/\tdirectory\n",
        );
        // Said on the daemon's line: that it holds, and that the other is
        // none of the machine's.
        super::asked_once(&claims, "links:carries/ber-ham");
        super::asked_once(&claims, "links:carries/ber-muc");
        assert_eq!(claims.len(), 1);
    }

    #[test]
    fn a_command_the_prober_runs_is_told_apart_from_a_claims_file() {
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let arguments = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        // Each called without what it needs: said how it is called, and
        // ended as a failure -- but the servers of one request, which read
        // it from their standard input.
        for command in [
            "serve-dhcp",
            "listen",
            "serve-dns",
            "serve-update",
            "ask-time",
            "confinement",
            "send-syn",
            "watch-segments",
            "flood-syns",
            "flood-discoveries",
            "xdp-stopped",
        ] {
            assert_eq!(
                super::subcommand(&arguments(&["atomos-testd", command])).map(exit),
                Some(exit(std::process::ExitCode::FAILURE)),
                "{command}"
            );
        }
        // A DHCP server on a device there is none of: refused, and ended as
        // a failure.
        assert_eq!(
            super::subcommand(&arguments(&[
                "atomos-testd",
                "serve-dhcp",
                "atomos-none0",
                "10.0.0.1",
                "10.0.0.2",
                "24",
                "/nonexistent/taken",
            ]))
            .map(exit),
            Some(exit(std::process::ExitCode::FAILURE))
        );
        // A claims file, or none, is the daemon's own run.
        assert!(super::subcommand(&arguments(&["atomos-testd", "/claims"])).is_none());
        assert!(super::subcommand(&arguments(&["atomos-testd"])).is_none());
    }

    #[test]
    fn the_world_s_resolver_is_told_its_certificate_and_key_together_or_neither() {
        // The address and the zone, and the certificate's and key's paths.
        type Told = Option<(String, String, Option<(String, String)>)>;

        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-serve-dns-")
            .tempdir()
            .expect("a directory of the test's own");
        let zone = temporary.path().join("zone");
        std::fs::write(&zone, ". 6 3600 00\n").expect("written");
        let zone = zone.to_string_lossy().into_owned();
        let told = |words: &[&str]| -> Told {
            let arguments: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            super::answering_told(&arguments).map(|(address, zone, certified)| {
                (
                    address.to_string(),
                    zone,
                    certified.map(|(certificate, key)| {
                        (certificate.display().to_string(), key.display().to_string())
                    }),
                )
            })
        };
        // In the clear, and over TLS with both files named.
        assert_eq!(
            told(&["9.9.9.9", &zone]),
            Some(("9.9.9.9".to_owned(), ". 6 3600 00\n".to_owned(), None))
        );
        assert_eq!(
            told(&["9.9.9.9", &zone, "/run/c.pem", "/run/k.pem"]),
            Some((
                "9.9.9.9".to_owned(),
                ". 6 3600 00\n".to_owned(),
                Some(("/run/c.pem".to_owned(), "/run/k.pem".to_owned()))
            ))
        );
        // A certificate without its key, a word too many, no address, an
        // unreadable zone: none of them what it is told.
        for words in [
            &["9.9.9.9", &zone, "/run/c.pem"][..],
            &["9.9.9.9", &zone, "/run/c.pem", "/run/k.pem", "more"],
            &["nine", &zone],
            &["9.9.9.9", "/nonexistent/zone"],
            &["9.9.9.9"],
        ] {
            assert_eq!(told(words), None, "{words:?}");
        }
        // And told it, but unable to read the certificate: a failure.
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let arguments: Vec<String> = [
            "atomos-testd",
            "serve-dns",
            "192.0.2.1",
            &zone,
            "/nonexistent/c.pem",
            "/nonexistent/k.pem",
        ]
        .iter()
        .map(|word| (*word).to_owned())
        .collect();
        assert_eq!(
            super::subcommand(&arguments).map(exit),
            Some(exit(std::process::ExitCode::FAILURE))
        );
    }

    #[test]
    fn what_came_of_a_break_is_said_with_why_nothing_was() {
        assert_eq!(super::said("broke", "dns:x", Ok(())), "TESTD broke dns:x");
        assert_eq!(
            super::said("mended", "dns:x", Err("no such claim".to_owned())),
            "TESTD mended dns:x\tno such claim"
        );
    }

    #[test]
    fn a_server_for_one_request_exits_as_it_answered() {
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
    fn a_claim_told_failing_is_named_or_begun_by_a_word_ending_its_part() {
        let failing = "dns:validates\nnetworks:aggregated/ boot:machine_id_kept\n";
        for id in [
            "dns:validates",
            "networks:aggregated/private",
            "boot:machine_id_kept",
        ] {
            assert!(super::told_failing(failing, id), "{id}");
        }
        for id in [
            "dns:refuses_forgeries",
            "networks:up/private",
            "dns:valid",
            "boot:machine_id_kept_after_reset",
        ] {
            assert!(!super::told_failing(failing, id), "{id}");
        }
        assert!(!super::told_failing("", "dns:validates"));
        assert!(!super::told_failing(" \n", "dns:validates"));
    }
}
